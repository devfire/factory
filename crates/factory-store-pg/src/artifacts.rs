use async_trait::async_trait;
use chrono::{DateTime, Utc};
use factory_core::error::{DomainError, RunStoreError};
use factory_core::identity::AuthContext;
use factory_core::ids::{ArtifactId, RunId, TaskId};
use factory_core::model::{Artifact, ArtifactSummary, MAX_ARTIFACT_BYTES, RunEventKind};
use factory_core::ports::{ArtifactSlice, ArtifactStore, NewArtifact, PutArtifactRequest};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use crate::PgStore;
use crate::db::{map_sqlx_err, push_event_tx};
use crate::mapping::{ArtifactRow, ArtifactSliceRow, ArtifactSummaryRow};

pub(crate) async fn insert_artifact_tx(
    tx: &mut Transaction<'_, Postgres>,
    run_id: RunId,
    task_id: TaskId,
    artifact: &NewArtifact,
    now: DateTime<Utc>,
) -> Result<(), RunStoreError> {
    // The task must belong to the run: without this check a caller could
    // attach artifacts (and `ArtifactCreated` events) of one run to a
    // task of another.
    let owned: Option<Uuid> =
        sqlx::query_scalar("SELECT id FROM workflow_tasks WHERE id = $1 AND run_id = $2")
            .bind(task_id.as_uuid())
            .bind(run_id.as_uuid())
            .fetch_optional(&mut **tx)
            .await
            .map_err(map_sqlx_err)?;
    if owned.is_none() {
        return Err(RunStoreError::InvalidTransition {
            reason: format!("task {task_id} does not belong to run {run_id}"),
        });
    }

    let size_i32 = i32::try_from(artifact.body().len()).map_err(|_| {
        RunStoreError::Domain(DomainError::ArtifactTooLarge {
            path: artifact.logical_path().as_str(),
            max_bytes: MAX_ARTIFACT_BYTES,
        })
    })?;

    sqlx::query(
        "INSERT INTO artifacts ( \
            id, run_id, task_id, logical_path, content_type, sha256, size_bytes, body, created_at \
         ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
    )
    .bind(artifact.id().as_uuid())
    .bind(run_id.as_uuid())
    .bind(task_id.as_uuid())
    .bind(artifact.logical_path().as_str())
    .bind(artifact.content_type())
    .bind(artifact.sha256().as_str())
    .bind(size_i32)
    .bind(artifact.body())
    .bind(now)
    .execute(&mut **tx)
    .await
    .map_err(map_sqlx_err)?;

    push_event_tx(
        tx,
        run_id,
        Some(task_id),
        RunEventKind::ArtifactCreated,
        serde_json::json!({
            "artifact_id": artifact.id(),
            "logical_path": artifact.logical_path().as_str(),
            "sha256": artifact.sha256().as_str(),
        }),
        now,
    )
    .await
}

impl PgStore {
    /// Test-support only: stores an artifact outside the fenced transitions.
    ///
    /// Production artifact writes go through `insert_artifact_tx` inside the
    /// fenced task transitions, so a worker that lost its lease cannot replace
    /// a plan or input after the fact. This unfenced helper exists so tests can
    /// seed artifacts directly.
    ///
    /// # Errors
    ///
    /// Returns [`RunStoreError::RunNotFound`] if the run is outside the caller
    /// tenant, [`RunStoreError::InvalidTransition`] if the task does not belong
    /// to the run, and the mapped `sqlx` error otherwise.
    pub async fn put_artifact(
        &self,
        auth: &AuthContext,
        artifact: PutArtifactRequest,
        now: DateTime<Utc>,
    ) -> Result<Artifact, RunStoreError> {
        let PutArtifactRequest {
            run_id,
            task_id,
            logical_path,
            content_type,
            body,
        } = artifact;
        let staged = NewArtifact::new(logical_path, content_type, body)?;
        // The run must belong to the caller's tenant.
        let owned: Option<Uuid> =
            sqlx::query_scalar("SELECT id FROM workflow_runs WHERE id = $1 AND tenant_id = $2")
                .bind(run_id.as_uuid())
                .bind(auth.tenant_id)
                .fetch_optional(&self.pool)
                .await
                .map_err(map_sqlx_err)?;
        if owned.is_none() {
            return Err(RunStoreError::RunNotFound(run_id));
        }
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;
        insert_artifact_tx(&mut tx, run_id, task_id, &staged, now).await?;
        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(staged.into_artifact(run_id, task_id, now))
    }
}

#[async_trait]
impl ArtifactStore for PgStore {
    async fn get_artifact(
        &self,
        auth: &AuthContext,
        artifact_id: ArtifactId,
    ) -> Result<Artifact, RunStoreError> {
        let row = sqlx::query_as::<_, ArtifactRow>(
            "SELECT a.* FROM artifacts a \
             JOIN workflow_runs r ON r.id = a.run_id \
             WHERE a.id = $1 AND r.tenant_id = $2",
        )
        .bind(artifact_id.as_uuid())
        .bind(auth.tenant_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_err)?
        .ok_or(RunStoreError::ArtifactNotFound(artifact_id))?;

        row.into_domain().map_err(Into::into)
    }

    async fn get_artifact_slice(
        &self,
        auth: &AuthContext,
        artifact_id: ArtifactId,
        offset: u64,
        limit: Option<u64>,
    ) -> Result<ArtifactSlice, RunStoreError> {
        let row = sqlx::query_as::<_, ArtifactSliceRow>(
            "SELECT a.run_id, a.task_id, a.logical_path, a.sha256, \
             octet_length(a.body) AS total_bytes, \
             substring(a.body, \
               (least($3::bigint, octet_length(a.body)::bigint) + 1)::int, \
               least($4::bigint, octet_length(a.body)::bigint)::int) AS body \
             FROM artifacts a \
             JOIN workflow_runs r ON r.id = a.run_id \
             WHERE a.id = $1 AND r.tenant_id = $2",
        )
        .bind(artifact_id.as_uuid())
        .bind(auth.tenant_id)
        .bind(i64::try_from(offset).unwrap_or(i64::MAX))
        .bind(i64::try_from(limit.unwrap_or(u64::MAX)).unwrap_or(i64::MAX))
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_err)?
        .ok_or(RunStoreError::ArtifactNotFound(artifact_id))?;
        row.into_domain().map_err(Into::into)
    }

    async fn list_artifact_summaries(
        &self,
        auth: &AuthContext,
        run_id: RunId,
    ) -> Result<Vec<ArtifactSummary>, RunStoreError> {
        let rows = sqlx::query_as::<_, ArtifactSummaryRow>(
            "SELECT a.id, a.run_id, a.task_id, a.logical_path, a.content_type, a.sha256, a.size_bytes, a.created_at \
             FROM artifacts a \
             JOIN workflow_runs r ON r.id = a.run_id \
             WHERE a.run_id = $1 AND r.tenant_id = $2 \
             ORDER BY a.created_at ASC, a.id ASC",
        )
        .bind(run_id.as_uuid())
        .bind(auth.tenant_id)
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_err)?;

        rows.into_iter()
            .map(|row| row.into_domain().map_err(Into::into))
            .collect()
    }
}
