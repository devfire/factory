//! Tenant-scoped run artifact reads.

use std::sync::Arc;

use axum::http::StatusCode;
use factory_core::identity::AuthContext;
use factory_core::ids::{ArtifactId, RunId, TaskId};
use factory_core::model::{Artifact, ArtifactSummary, WorkflowTask};
use factory_core::ports::{ArtifactStore, RunQueryStore};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::dto::{DEFAULT_TASK_LOG_LIMIT_BYTES, MAX_TASK_LOG_LIMIT_BYTES};
use crate::error::ApiError;

/// A resolved raw log page before HTTP framing.
pub struct TaskLogPage {
    pub filename: String,
    pub etag: String,
    pub total_bytes: u64,
    pub offset: u64,
    pub body: Vec<u8>,
}

#[derive(Clone)]
pub struct ArtifactService {
    runs: Arc<dyn RunQueryStore>,
    artifacts: Arc<dyn ArtifactStore>,
}

impl ArtifactService {
    #[must_use]
    pub fn new(runs: Arc<dyn RunQueryStore>, artifacts: Arc<dyn ArtifactStore>) -> Self {
        Self { runs, artifacts }
    }

    /// Metadata of a run's artifacts; `404` for an unknown run.
    pub async fn list(
        &self,
        auth: &AuthContext,
        run_id: RunId,
    ) -> Result<Vec<ArtifactSummary>, ApiError> {
        self.runs.get_run(auth, run_id).await?;
        self.summaries(auth, run_id).await
    }

    /// [`list`](Self::list) for a caller that has already loaded the run.
    pub async fn summaries(
        &self,
        auth: &AuthContext,
        run_id: RunId,
    ) -> Result<Vec<ArtifactSummary>, ApiError> {
        Ok(self.artifacts.list_artifact_summaries(auth, run_id).await?)
    }

    pub async fn get(&self, auth: &AuthContext, id: ArtifactId) -> Result<Artifact, ApiError> {
        Ok(self.artifacts.get_artifact(auth, id).await?)
    }

    /// An artifact addressed through its run; `404` if it belongs to another.
    pub async fn get_for_run(
        &self,
        auth: &AuthContext,
        run_id: RunId,
        id: ArtifactId,
    ) -> Result<Artifact, ApiError> {
        let artifact = self.get(auth, id).await?;
        if artifact.run_id != run_id {
            return Err(ApiError::not_found(format!(
                "artifact {id} not found for run {run_id}"
            )));
        }
        Ok(artifact)
    }

    async fn load_task_in_run(
        &self,
        auth: &AuthContext,
        run_id: RunId,
        task_id: TaskId,
    ) -> Result<WorkflowTask, ApiError> {
        // Tenant-scoped single-task fetch so foreign or missing runs/tasks return 404.
        self.runs
            .get_task(auth, run_id, task_id)
            .await
            .map_err(|err| {
                if matches!(err, factory_core::error::StoreError::TaskNotFound(_)) {
                    ApiError::not_found(format!("task {task_id} not found for run {run_id}"))
                } else {
                    ApiError::from_store(err, None)
                }
            })
    }

    /// Task plus its artifact summaries for log metadata listing.
    pub async fn task_log_metadata(
        &self,
        auth: &AuthContext,
        run_id: RunId,
        task_id: TaskId,
    ) -> Result<(WorkflowTask, Vec<ArtifactSummary>), ApiError> {
        let task = self.load_task_in_run(auth, run_id, task_id).await?;
        let summaries = self
            .artifacts
            .list_artifact_summaries(auth, run_id)
            .await?;
        Ok((
            task,
            summaries
                .into_iter()
                .filter(|a| a.task_id == task_id)
                .collect(),
        ))
    }

    /// A page of a task log (`input`, `output`, or artifact UUID).
    pub async fn task_log_page(
        &self,
        auth: &AuthContext,
        run_id: RunId,
        task_id: TaskId,
        log_id: &str,
        offset: Option<u64>,
        limit: Option<u64>,
    ) -> Result<TaskLogPage, ApiError> {
        let page = validate_page(offset, limit)?;
        let task = self.load_task_in_run(auth, run_id, task_id).await?;
        match log_id {
            "input" => serialize_json_log(
                &format!("{}-{}-input.json", task.state_name, task.id),
                &task.input_json,
                page,
            ),
            "output" => {
                let output = task.output_json.as_ref().ok_or_else(|| {
                    ApiError::not_found(format!("output log not recorded for task {task_id}"))
                })?;
                serialize_json_log(
                    &format!("{}-{}-output.json", task.state_name, task.id),
                    output,
                    page,
                )
            }
            other => {
                let artifact_uuid = Uuid::parse_str(other).map_err(|_| {
                    ApiError::not_found(format!("log `{other}` not found for task {task_id}"))
                })?;
                let aid = ArtifactId::from_uuid(artifact_uuid);
                let off = page.map_or(0, |(offset, _)| offset);
                let slice = self
                    .artifacts
                    .get_artifact_slice(auth, aid, off, page.map(|(_, limit)| limit))
                    .await?;
                if slice.run_id != run_id || slice.task_id != task_id {
                    return Err(ApiError::not_found(format!(
                        "log {aid} not found for task {task_id} in run {run_id}"
                    )));
                }
                let start = off.min(slice.total_bytes);
                Ok(TaskLogPage {
                    filename: slice.logical_path.as_str(),
                    etag: slice.sha256.as_str().to_owned(),
                    total_bytes: slice.total_bytes,
                    offset: start,
                    body: slice.body,
                })
            }
        }
    }
}

fn validate_page(offset: Option<u64>, limit: Option<u64>) -> Result<Option<(u64, u64)>, ApiError> {
    if offset.is_none() && limit.is_none() {
        return Ok(None);
    }
    let offset = offset.unwrap_or(0);
    let limit = limit.unwrap_or(DEFAULT_TASK_LOG_LIMIT_BYTES);
    if !(1..=MAX_TASK_LOG_LIMIT_BYTES).contains(&limit) {
        return Err(ApiError::unprocessable(format!(
            "limit must be in 1..={MAX_TASK_LOG_LIMIT_BYTES}"
        )));
    }
    Ok(Some((offset, limit)))
}

fn serialize_json_log(
    filename: &str,
    value: &serde_json::Value,
    page: Option<(u64, u64)>,
) -> Result<TaskLogPage, ApiError> {
    let full = serde_json::to_vec(value).map_err(|_| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "urn:factory:error:internal",
            "Internal Server Error",
            "failed to serialize task JSON log",
        )
    })?;
    let digest = Sha256::digest(&full);
    let total_bytes = u64::try_from(full.len()).unwrap_or(u64::MAX);
    let (offset, body) = match page {
        None => (0, full),
        Some((offset, limit)) => {
            let start = usize::try_from(offset)
                .unwrap_or(usize::MAX)
                .min(full.len());
            let end = start
                .saturating_add(usize::try_from(limit).unwrap_or(usize::MAX))
                .min(full.len());
            (
                u64::try_from(start).unwrap_or(total_bytes),
                full.get(start..end).unwrap_or_default().to_vec(),
            )
        }
    };
    Ok(TaskLogPage {
        filename: filename.to_owned(),
        etag: hex::encode(digest),
        total_bytes,
        offset,
        body,
    })
}
