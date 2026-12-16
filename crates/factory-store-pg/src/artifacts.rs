use async_trait::async_trait;
use chrono::{DateTime, Utc};
use factory_core::error::{DomainError, StoreError};
use factory_core::ids::{ArtifactId, RelativeArtifactPath, RunId, Sha256Hex, TaskId};
use factory_core::model::{Artifact, ArtifactSummary, MAX_ARTIFACT_BYTES};
use factory_core::ports::ArtifactStore;

use crate::PgStore;
use crate::db::{map_sqlx_err, push_event_tx};
use crate::mapping::{row_to_artifact, row_to_artifact_summary};

#[async_trait]
impl ArtifactStore for PgStore {
    async fn put_artifact(
        &self,
        run_id: RunId,
        task_id: TaskId,
        logical_path: RelativeArtifactPath,
        content_type: &str,
        body: Vec<u8>,
        now: DateTime<Utc>,
    ) -> Result<Artifact, StoreError> {
        if body.len() > MAX_ARTIFACT_BYTES {
            return Err(StoreError::Domain(DomainError::ArtifactTooLarge {
                path: logical_path.as_str(),
                max_bytes: MAX_ARTIFACT_BYTES,
            }));
        }
        let size_i32 = i32::try_from(body.len()).map_err(|_| {
            StoreError::Domain(DomainError::ArtifactTooLarge {
                path: logical_path.as_str(),
                max_bytes: MAX_ARTIFACT_BYTES,
            })
        })?;
        let artifact_id = ArtifactId::new();
        let sha256 = Sha256Hex::digest_bytes(&body);

        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;
        sqlx::query(
            "INSERT INTO artifacts ( \
                id, run_id, task_id, logical_path, content_type, sha256, size_bytes, body, created_at \
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
        )
        .bind(artifact_id.as_uuid())
        .bind(run_id.as_uuid())
        .bind(task_id.as_uuid())
        .bind(logical_path.as_str())
        .bind(content_type)
        .bind(sha256.as_str())
        .bind(size_i32)
        .bind(&body)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        push_event_tx(
            &mut tx,
            run_id,
            Some(task_id),
            "ArtifactCreated",
            serde_json::json!({
                "artifact_id": artifact_id,
                "logical_path": logical_path.as_str(),
                "sha256": sha256.as_str(),
            }),
            now,
        )
        .await?;

        tx.commit().await.map_err(map_sqlx_err)?;

        Ok(Artifact {
            id: artifact_id,
            run_id,
            task_id,
            logical_path,
            content_type: content_type.to_owned(),
            sha256,
            body,
            created_at: now,
        })
    }

    async fn get_artifact(&self, artifact_id: ArtifactId) -> Result<Artifact, StoreError> {
        let row = sqlx::query("SELECT * FROM artifacts WHERE id = $1")
            .bind(artifact_id.as_uuid())
            .fetch_optional(&self.pool)
            .await
            .map_err(map_sqlx_err)?
            .ok_or(StoreError::ArtifactNotFound(artifact_id))?;

        row_to_artifact(&row)
    }

    async fn list_artifacts(&self, run_id: RunId) -> Result<Vec<Artifact>, StoreError> {
        let rows =
            sqlx::query("SELECT * FROM artifacts WHERE run_id = $1 ORDER BY created_at ASC, id ASC")
                .bind(run_id.as_uuid())
                .fetch_all(&self.pool)
                .await
                .map_err(map_sqlx_err)?;

        rows.iter().map(row_to_artifact).collect()
    }

    async fn list_artifact_summaries(
        &self,
        run_id: RunId,
    ) -> Result<Vec<ArtifactSummary>, StoreError> {
        let rows = sqlx::query(
            "SELECT id, run_id, task_id, logical_path, content_type, sha256, size_bytes, created_at \
             FROM artifacts WHERE run_id = $1 ORDER BY created_at ASC, id ASC",
        )
        .bind(run_id.as_uuid())
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_err)?;

        rows.iter().map(row_to_artifact_summary).collect()
    }
}
