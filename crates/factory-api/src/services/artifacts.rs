//! Tenant-scoped run artifact reads.

use std::sync::Arc;

use factory_core::identity::AuthContext;
use factory_core::ids::{ArtifactId, RunId};
use factory_core::model::{Artifact, ArtifactSummary};
use factory_core::ports::{ArtifactStore, RunQueryStore};

use crate::error::ApiError;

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
}
