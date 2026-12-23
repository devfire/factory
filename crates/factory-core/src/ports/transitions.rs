//! Value types carried by `RunStore` state transitions.

use crate::error::DomainError;
use crate::ids::{
    ArtifactId, LeaseEpoch, RelativeArtifactPath, RevisionId, RunId, Sha256Hex, StateName, TaskId,
    WorkerId,
};
use crate::model::{ApprovalBinding, Artifact, CostUsd, MAX_ARTIFACT_BYTES, RunStatus, TaskStatus};
use chrono::{DateTime, Utc};
use std::time::Duration;

/// Failure text persisted in run status and events, capped at
/// [`Self::MAX_BYTES`] on construction so no store can be handed more.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FailureMessage(String);

impl FailureMessage {
    pub const MAX_BYTES: usize = 2 * 1024;

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Keeps the head of an oversized message, cut on a char boundary.
impl From<String> for FailureMessage {
    fn from(mut message: String) -> Self {
        if message.len() > Self::MAX_BYTES {
            let mut end = Self::MAX_BYTES;
            while !message.is_char_boundary(end) {
                end -= 1;
            }
            message.truncate(end);
        }
        Self(message)
    }
}

/// Fenced lease identity carried by task state transitions.
#[derive(Debug, Clone)]
pub struct LeaseFence {
    pub run_id: RunId,
    pub task_id: TaskId,
    pub lease_owner: WorkerId,
    pub lease_epoch: LeaseEpoch,
}

/// Parameters for atomically completing a task and scheduling the next state.
#[derive(Debug, Clone)]
pub struct CompleteTaskTransition {
    pub fence: LeaseFence,
    pub output_json: serde_json::Value,
    pub output_revision: Option<NewWorkspaceRevision>,
    pub artifacts: Vec<NewArtifact>,
    pub cost_delta_usd: CostUsd,
    pub active_seconds_delta: u64,
    pub next: NextRunAction,
    /// Per-connection known spend (issue #52 Phase 2) debited to
    /// `llm_providers.spent_micros_usd` in the same transaction as the
    /// run-cost debit. Empty for non-LLM tasks and env-global spend.
    pub llm_debits: Vec<(uuid::Uuid, CostUsd)>,
}

/// Validated, pre-hashed artifact staged for atomic persistence during task completion.
#[derive(Debug, Clone)]
pub struct NewArtifact {
    id: ArtifactId,
    logical_path: RelativeArtifactPath,
    content_type: String,
    sha256: Sha256Hex,
    body: Vec<u8>,
}

impl NewArtifact {
    /// Validates payload size against [`MAX_ARTIFACT_BYTES`], assigns an [`ArtifactId`],
    /// and computes the content SHA-256 digest.
    ///
    /// # Errors
    ///
    /// Returns `DomainError::ArtifactTooLarge` when `body` exceeds
    /// [`MAX_ARTIFACT_BYTES`] (or cannot fit in an `i32` length).
    pub fn new(
        logical_path: RelativeArtifactPath,
        content_type: impl Into<String>,
        body: Vec<u8>,
    ) -> Result<Self, DomainError> {
        if body.len() > MAX_ARTIFACT_BYTES || i32::try_from(body.len()).is_err() {
            return Err(DomainError::ArtifactTooLarge {
                path: logical_path.as_str(),
                max_bytes: MAX_ARTIFACT_BYTES,
            });
        }
        let sha256 = Sha256Hex::digest_bytes(&body);
        Ok(Self {
            id: ArtifactId::new(),
            logical_path,
            content_type: content_type.into(),
            sha256,
            body,
        })
    }

    #[must_use]
    pub const fn id(&self) -> ArtifactId {
        self.id
    }

    #[must_use]
    pub const fn logical_path(&self) -> &RelativeArtifactPath {
        &self.logical_path
    }

    #[must_use]
    pub fn content_type(&self) -> &str {
        &self.content_type
    }

    #[must_use]
    pub const fn sha256(&self) -> &Sha256Hex {
        &self.sha256
    }

    #[must_use]
    pub fn body(&self) -> &[u8] {
        &self.body
    }

    /// Converts this staged artifact into a persisted [`Artifact`] record.
    #[must_use]
    pub fn into_artifact(
        self,
        run_id: RunId,
        task_id: TaskId,
        created_at: DateTime<Utc>,
    ) -> Artifact {
        Artifact {
            id: self.id,
            run_id,
            task_id,
            logical_path: self.logical_path,
            content_type: self.content_type,
            sha256: self.sha256,
            body: self.body,
            created_at,
        }
    }
}

/// New immutable workspace revision produced by a task.
#[derive(Debug, Clone)]
pub struct NewWorkspaceRevision {
    pub repo_url: String,
    pub base_commit_sha: crate::ids::CommitSha,
    pub revision_ref: String,
    pub parent_revision_id: Option<RevisionId>,
}

/// Parameters for atomically failing a fenced task.
#[derive(Debug, Clone)]
pub struct FailTaskTransition {
    pub fence: LeaseFence,
    pub task_status: TaskStatus,
    pub error_code: String,
    pub message: FailureMessage,
    /// Logs persisted in the same transaction as the failure.
    pub artifacts: Vec<NewArtifact>,
    /// Spend observed before the failure; debited from the run so a
    /// failed attempt is not free.
    pub cost_delta_usd: CostUsd,
    /// Active harness time before the failure, in whole seconds (rounded
    /// up); charged against the run so it cannot be evaded by failing.
    pub active_seconds_delta: u64,
    /// Per-connection known spend debited alongside the run debit
    /// (issue #52 Phase 2); empty on the harness-error path, whose
    /// observed cost carries no per-provider breakdown.
    pub llm_debits: Vec<(uuid::Uuid, CostUsd)>,
}

/// Parameters for atomically scheduling a fenced retry with persisted `next_run_at`.
#[derive(Debug, Clone)]
pub struct ScheduleRetryTransition {
    pub fence: LeaseFence,
    pub next_run_at: DateTime<Utc>,
    pub error_code: String,
    pub message: FailureMessage,
    /// Logs persisted in the same transaction as the failure.
    pub artifacts: Vec<NewArtifact>,
    /// Spend observed before the failure; debited from the run so a
    /// retried attempt is not free.
    pub cost_delta_usd: CostUsd,
    /// Active harness time before the failure, in whole seconds (rounded
    /// up); charged against the run so retries consume `max_active_seconds`.
    pub active_seconds_delta: u64,
    /// Per-connection known spend debited alongside the run debit
    /// (issue #83); empty for env-global spend and pre-proxy failures.
    pub llm_debits: Vec<(uuid::Uuid, CostUsd)>,
}

/// Counts of state transitions performed during a lock-free maintenance sweep.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct SweepReport {
    pub reclaimed_ready: u64,
    pub marked_outcome_unknown: u64,
    pub promoted_retries: u64,
    pub expired_approvals: u64,
    pub timed_out_runs: u64,
    pub expired_sessions: u64,
    pub pruned_idempotency_keys: u64,
    pub pruned_skill_blobs: u64,
}

/// Atomic next action committed alongside task completion.
#[derive(Debug, Clone)]
pub enum NextRunAction {
    /// Schedule a follow-up task in `Ready` state.
    ScheduleTask {
        state_name: StateName,
        idempotency_policy: crate::model::IdempotencyPolicy,
        input_json: serde_json::Value,
        use_output_revision: bool,
    },
    /// Pause the run at a human approval gate bound to the generated plan artifact.
    WaitForApproval {
        state_name: StateName,
        binding: ApprovalBinding,
        prompt: String,
        timeout: Duration,
    },
    /// Finish the workflow run with a terminal status.
    FinishRun { status: RunStatus },
}
