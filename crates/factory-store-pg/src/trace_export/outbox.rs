//! The export outbox: claim with a token and lease, settle by generation, as
//! the status outbox does.

use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use factory_core::error::RunStoreError;
use factory_core::ids::{AttemptId, RunId, TraceDestinationId};
use factory_core::trace::{
    ClaimedExport, ExportSource, ExportTarget, ExportUnit, TraceExportStore, TraceSigningKey,
    TraceSigningKeyStore,
};
use sqlx::FromRow;
use uuid::Uuid;

use super::auth_columns::AuthColumns;
use crate::PgStore;
use crate::db::{due_in, lease_ttl_micros, map_sqlx_err};

#[derive(FromRow)]
struct ClaimRow {
    destination_id: Uuid,
    tenant_id: Uuid,
    endpoint: String,
    auth_type: String,
    issuer: Option<String>,
    header_names: Vec<String>,
    credential: Option<Vec<u8>>,
    credential_key_id: Option<String>,
    capture_content: bool,
    run_id: Uuid,
    unit: String,
    unit_id: Uuid,
    generation: i64,
    claim_token: Uuid,
    attempts: i32,
    sent_before: bool,
}

impl TryFrom<ClaimRow> for ClaimedExport {
    type Error = RunStoreError;

    fn try_from(row: ClaimRow) -> Result<Self, RunStoreError> {
        let unit = match row.unit.as_str() {
            "attempt" => ExportUnit::Attempt(AttemptId::from_uuid(row.unit_id)),
            "run" => ExportUnit::Run,
            other => {
                return Err(RunStoreError::Decode {
                    entity: "trace_export",
                    message: format!("unknown unit {other:?}"),
                    source: None,
                });
            }
        };
        let auth = AuthColumns {
            auth_type: row.auth_type,
            issuer: row.issuer,
            header_names: row.header_names,
            credential: row.credential,
            credential_key_id: row.credential_key_id,
        }
        .stored()?;
        Ok(Self {
            target: ExportTarget {
                id: TraceDestinationId::from_uuid(row.destination_id),
                tenant_id: row.tenant_id,
                endpoint: row.endpoint,
                auth,
                capture_content: row.capture_content,
            },
            run_id: RunId::from_uuid(row.run_id),
            unit,
            generation: row.generation,
            claim_token: row.claim_token,
            attempts: u32::try_from(row.attempts).unwrap_or(u32::MAX),
            sent_before: row.sent_before,
        })
    }
}

fn unit_id(claim: &ClaimedExport) -> Uuid {
    match claim.unit {
        ExportUnit::Attempt(attempt) => attempt.as_uuid(),
        ExportUnit::Run => claim.run_id.as_uuid(),
    }
}

fn uuids(ids: &[TraceDestinationId]) -> Vec<Uuid> {
    ids.iter().map(TraceDestinationId::as_uuid).collect()
}

impl PgStore {
    pub(crate) async fn release_attempt_export_inner(
        &self,
        attempt_id: AttemptId,
    ) -> Result<(), RunStoreError> {
        sqlx::query(
            "UPDATE trace_exports SET generation = generation + 1, status = 'pending', \
                 attempts = 0, next_attempt_at = NOW(), updated_at = NOW() \
             WHERE unit_id = $1 AND unit = 'attempt'",
        )
        .bind(attempt_id.as_uuid())
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        Ok(())
    }

    /// Locks the destination row first, so a settle and a delete of the
    /// destination take the same two locks in the same order (#509);
    /// `DELETE` locks the destination and then cascades over its exports.
    /// Returns `false` when the destination is gone: its exports were
    /// cascaded away, so the claim is settled by definition.
    async fn lock_destination(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        claim: &ClaimedExport,
    ) -> Result<bool, RunStoreError> {
        let held: Option<Uuid> =
            sqlx::query_scalar("SELECT id FROM trace_destinations WHERE id = $1 FOR NO KEY UPDATE")
                .bind(claim.target.id.as_uuid())
                .fetch_optional(&mut **tx)
                .await
                .map_err(map_sqlx_err)?;
        Ok(held.is_some())
    }

    /// Records a failed send on the row and its destination. `dead` gives the
    /// row up, unless data arrived during the send.
    async fn fail_export(
        &self,
        claim: &ClaimedExport,
        delay: Duration,
        dead: bool,
        error: &str,
    ) -> Result<(), RunStoreError> {
        let delay_micros = i64::try_from(delay.as_micros()).unwrap_or(i64::MAX);
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;
        if !self.lock_destination(&mut tx, claim).await? {
            tx.commit().await.map_err(map_sqlx_err)?;
            return Ok(());
        }
        let settled = sqlx::query(
            "UPDATE trace_exports SET \
                 status = CASE WHEN $5 AND generation = $4 THEN 'dead_letter' ELSE 'pending' END, \
                 next_attempt_at = CASE WHEN generation = $4 \
                     THEN NOW() + $6 * INTERVAL '1 microsecond' ELSE NOW() END, \
                 lease_expires_at = NULL, claim_token = NULL, updated_at = NOW() \
             WHERE destination_id = $1 AND unit_id = $2 AND claim_token = $3",
        )
        .bind(claim.target.id.as_uuid())
        .bind(unit_id(claim))
        .bind(claim.claim_token)
        .bind(claim.generation)
        .bind(dead)
        .bind(delay_micros)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;
        if settled.rows_affected() == 1 {
            sqlx::query(
                "UPDATE trace_destinations SET last_error = $2, last_error_at = NOW() \
                 WHERE id = $1",
            )
            .bind(claim.target.id.as_uuid())
            .bind(error)
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx_err)?;
        }
        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(())
    }
}

#[async_trait]
impl TraceExportStore for PgStore {
    async fn next_export_due(
        &self,
        busy: &[TraceDestinationId],
    ) -> Result<Option<Duration>, RunStoreError> {
        let millis: Option<i64> = sqlx::query_scalar(
            "SELECT (EXTRACT(EPOCH FROM \
                 MIN(GREATEST(e.next_attempt_at, e.lease_expires_at)) - NOW()) * 1000)::BIGINT \
             FROM trace_exports e JOIN trace_destinations d ON d.id = e.destination_id \
             WHERE e.status = 'pending' AND d.enabled AND d.id <> ALL($1)",
        )
        .bind(uuids(busy))
        .fetch_one(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        Ok(due_in(millis))
    }

    async fn claim_exports(
        &self,
        lease_ttl: Duration,
        busy: &[TraceDestinationId],
        limit: u32,
    ) -> Result<Vec<ClaimedExport>, RunStoreError> {
        let ttl_micros = lease_ttl_micros(lease_ttl)?;
        let rows = sqlx::query_as::<_, ClaimRow>(
            "WITH due AS ( \
                 SELECT d.id AS destination_id, x.unit_id FROM trace_destinations d \
                 CROSS JOIN LATERAL ( \
                     SELECT unit_id, next_attempt_at FROM trace_exports \
                     WHERE destination_id = d.id AND status = 'pending' \
                       AND next_attempt_at <= NOW() \
                       AND (lease_expires_at IS NULL OR lease_expires_at <= NOW()) \
                     ORDER BY next_attempt_at LIMIT 1 FOR UPDATE SKIP LOCKED \
                 ) x \
                 WHERE d.enabled AND d.id <> ALL($2) \
                 ORDER BY x.next_attempt_at LIMIT $3 \
             ) \
             UPDATE trace_exports e SET \
                 lease_expires_at = NOW() + $1 * INTERVAL '1 microsecond', \
                 claim_token = gen_random_uuid(), attempts = e.attempts + 1, updated_at = NOW() \
             FROM due, trace_destinations d \
             WHERE e.destination_id = due.destination_id AND e.unit_id = due.unit_id \
               AND d.id = e.destination_id \
             RETURNING e.destination_id, d.tenant_id, d.endpoint, d.auth_type, d.issuer, \
                 d.header_names, d.credential, d.credential_key_id, d.capture_content, \
                 e.run_id, e.unit, e.unit_id, e.generation, e.claim_token, e.attempts, \
                 (e.first_sent_at IS NOT NULL) AS sent_before",
        )
        .bind(ttl_micros)
        .bind(uuids(busy))
        .bind(i64::from(limit))
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        rows.into_iter().map(TryInto::try_into).collect()
    }

    async fn load_export(
        &self,
        claim: &ClaimedExport,
    ) -> Result<Option<ExportSource>, RunStoreError> {
        let source = match self
            .trace_source(claim.target.tenant_id, claim.run_id)
            .await
        {
            Ok(source) => source,
            Err(RunStoreError::RunNotFound(_)) => return Ok(None),
            Err(error) => return Err(error),
        };
        let ExportUnit::Attempt(attempt_id) = claim.unit else {
            return Ok(Some(ExportSource {
                source,
                spans: Vec::new(),
                transcript: None,
            }));
        };
        let Some(attempt) = source.attempts.iter().find(|a| a.id == attempt_id) else {
            return Ok(None);
        };
        let spans = self.attempt_spans(claim.run_id, attempt_id).await?;
        let transcript = if claim.target.capture_content {
            sqlx::query_scalar(
                "SELECT body FROM artifacts WHERE run_id = $1 AND task_id = $2 \
                 AND logical_path LIKE $3 ORDER BY created_at DESC LIMIT 1",
            )
            .bind(claim.run_id.as_uuid())
            .bind(attempt.task_id.as_uuid())
            .bind(format!("logs/%-attempt-{}-stdout.jsonl", attempt.number))
            .fetch_optional(&self.pool)
            .await
            .map_err(map_sqlx_err)?
        } else {
            None
        };
        Ok(Some(ExportSource {
            source,
            spans,
            transcript,
        }))
    }

    async fn mark_export_sending(&self, claim: &ClaimedExport) -> Result<(), RunStoreError> {
        sqlx::query(
            "UPDATE trace_exports SET first_sent_at = COALESCE(first_sent_at, NOW()) \
             WHERE destination_id = $1 AND unit_id = $2 AND claim_token = $3",
        )
        .bind(claim.target.id.as_uuid())
        .bind(unit_id(claim))
        .bind(claim.claim_token)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        Ok(())
    }

    async fn mark_export_delivered(
        &self,
        claim: &ClaimedExport,
        error: Option<&str>,
    ) -> Result<(), RunStoreError> {
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;
        if !self.lock_destination(&mut tx, claim).await? {
            tx.commit().await.map_err(map_sqlx_err)?;
            return Ok(());
        }
        let settled = sqlx::query(
            "UPDATE trace_exports SET \
                 status = CASE WHEN generation = $4 THEN 'delivered' ELSE 'pending' END, \
                 next_attempt_at = CASE WHEN generation = $4 THEN next_attempt_at ELSE NOW() END, \
                 attempts = CASE WHEN generation = $4 THEN attempts ELSE 0 END, \
                 lease_expires_at = NULL, claim_token = NULL, updated_at = NOW() \
             WHERE destination_id = $1 AND unit_id = $2 AND claim_token = $3",
        )
        .bind(claim.target.id.as_uuid())
        .bind(unit_id(claim))
        .bind(claim.claim_token)
        .bind(claim.generation)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;
        if settled.rows_affected() == 1 {
            sqlx::query(
                "UPDATE trace_destinations SET last_success_at = NOW(), \
                 last_error = COALESCE($2, last_error), \
                 last_error_at = CASE WHEN $2 IS NULL THEN last_error_at ELSE NOW() END \
                 WHERE id = $1",
            )
            .bind(claim.target.id.as_uuid())
            .bind(error)
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx_err)?;
        }
        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(())
    }

    async fn retry_export(
        &self,
        claim: &ClaimedExport,
        delay: Duration,
        error: &str,
    ) -> Result<(), RunStoreError> {
        self.fail_export(claim, delay, false, error).await
    }

    async fn dead_letter_export(
        &self,
        claim: &ClaimedExport,
        error: &str,
    ) -> Result<(), RunStoreError> {
        self.fail_export(claim, Duration::ZERO, true, error).await
    }
}

#[async_trait]
impl TraceSigningKeyStore for PgStore {
    async fn publish_signing_key(
        &self,
        key: &TraceSigningKey,
        expires_at: DateTime<Utc>,
    ) -> Result<(), RunStoreError> {
        sqlx::query(
            "INSERT INTO trace_signing_keys (kid, public_key, created_at, expires_at) \
             VALUES ($1, $2, NOW(), $3)",
        )
        .bind(key.kid)
        .bind(&key.public_key)
        .bind(expires_at)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        Ok(())
    }
}
