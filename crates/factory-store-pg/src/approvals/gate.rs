//! Direct entry into a `wait_for_approval` state from an approval
//! decision (#334.7), mirroring the worker-driven path where a
//! `Ready` gate task completes into `NextRunAction::WaitForApproval`.

use std::time::Duration;

use chrono::{DateTime, Utc};
use factory_core::error::RunStoreError;
use factory_core::ids::{ArtifactId, CommitSha, RunId, Sha256Hex, StateName};
use factory_core::model::ApprovalBinding;
use factory_dsl::WaitForApprovalState;
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use crate::db::map_sqlx_err;

/// Why entering the next gate failed. A missing plan artifact is a
/// workflow-shape problem the decision must not roll back over (#472):
/// the caller commits the decision and fails the run with the reason,
/// as the worker-driven path does. Every other failure propagates.
pub(super) enum GateEntryError {
    MissingArtifact { artifact: String },
    Store(RunStoreError),
}

impl From<RunStoreError> for GateEntryError {
    fn from(err: RunStoreError) -> Self {
        Self::Store(err)
    }
}

impl From<factory_core::error::SharedStoreError> for GateEntryError {
    fn from(err: factory_core::error::SharedStoreError) -> Self {
        Self::Store(err.into())
    }
}

impl From<factory_core::error::DomainError> for GateEntryError {
    fn from(err: factory_core::error::DomainError) -> Self {
        Self::Store(err.into())
    }
}

/// Resolves the plan artifact binding and inserts the
/// `WaitingApproval` task plus the pending approval request for
/// `gate_state`, counting the decision as one transition.
#[allow(clippy::too_many_arguments)]
pub(super) async fn enter_next_gate_tx(
    tx: &mut Transaction<'_, Postgres>,
    run_id: RunId,
    gate_state: &StateName,
    input_revision_id: Option<Uuid>,
    wait: &WaitForApprovalState,
    now: DateTime<Utc>,
) -> Result<(), GateEntryError> {
    let (base_commit_sha, workflow_sha256, wall_clock_deadline_at): (
        String,
        String,
        DateTime<Utc>,
    ) = sqlx::query_as(
        "SELECT base_commit_sha, workflow_sha256, wall_clock_deadline_at \
         FROM workflow_runs WHERE id = $1",
    )
    .bind(run_id.as_uuid())
    .fetch_one(&mut **tx)
    .await
    .map_err(map_sqlx_err)?;
    let plan: Option<(Uuid, String)> = sqlx::query_as(
        "SELECT id, sha256 FROM artifacts \
         WHERE run_id = $1 AND logical_path = $2 \
         ORDER BY created_at DESC, id DESC LIMIT 1",
    )
    .bind(run_id.as_uuid())
    .bind(wait.plan_artifact.as_str())
    .fetch_optional(&mut **tx)
    .await
    .map_err(map_sqlx_err)?;
    let Some((plan_artifact_id, plan_sha256)) = plan else {
        return Err(GateEntryError::MissingArtifact {
            artifact: wait.plan_artifact.clone(),
        });
    };
    let remaining = wall_clock_deadline_at
        .signed_duration_since(now)
        .to_std()
        .unwrap_or_default();
    let binding = ApprovalBinding {
        plan_artifact_id: ArtifactId::from_uuid(plan_artifact_id),
        plan_sha256: Sha256Hex::parse(&plan_sha256)?,
        base_commit_sha: CommitSha::parse(&base_commit_sha)?,
        workflow_sha256: Sha256Hex::parse(&workflow_sha256)?,
    };
    crate::transitions::enter_approval_wait_tx(
        tx,
        run_id,
        gate_state,
        input_revision_id,
        binding,
        &wait.prompt,
        Duration::from_secs(wait.timeout_secs).min(remaining),
        now,
    )
    .await?;
    sqlx::query(
        "UPDATE workflow_runs \
         SET transitions_count = transitions_count + 1, updated_at = $1 \
         WHERE id = $2",
    )
    .bind(now)
    .bind(run_id.as_uuid())
    .execute(&mut **tx)
    .await
    .map_err(map_sqlx_err)?;
    Ok(())
}
