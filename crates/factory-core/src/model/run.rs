use crate::identity::AuthContext;
use crate::ids::CommitSha;
use crate::ids::{
    AttemptId, ExternalExecutionId, LeaseEpoch, RepositoryId, RevisionId, RunId, Sha256Hex,
    StateName, TaskId, WorkItemId, WorkerId, WorkflowId,
};
use crate::intake::RunWorkOrigin;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

use super::{
    AttemptErrorKind, AttemptStatus, CostUsd, IdempotencyPolicy, RunLimits, RunStatus, TaskStatus,
    WorkspaceRevision,
};

/// Durable workflow run record.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WorkflowRun {
    pub id: RunId,
    /// Owning tenant; every read/write path is scoped to it.
    pub tenant_id: uuid::Uuid,
    #[serde(default)]
    pub workflow_id: Option<WorkflowId>,
    #[serde(default)]
    pub workflow_revision: Option<u32>,
    pub workflow_name: String,
    pub workflow_yaml: String,
    pub workflow_sha256: Sha256Hex,
    /// Clone URL; a snapshot of the repository's when `repository_id` is set.
    pub repo_url: String,
    /// The registered repository; only such runs get forge credentials.
    #[serde(default)]
    pub repository_id: Option<RepositoryId>,
    /// Repository environment snapshotted at creation.
    #[serde(default)]
    pub environment: BTreeMap<String, String>,
    /// Login of the user who started the run.
    pub requested_by: String,
    /// Work item that dispatched this run, when started from the intake backlog.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub work_item_id: Option<WorkItemId>,
    /// External issue/source metadata carried onto the run for templates and PR links.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<RunWorkOrigin>,
    /// Change request (PR) URL created by a `git_publish` step, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub change_request_url: Option<String>,
    pub base_commit_sha: CommitSha,
    pub prompt: String,
    pub verify_command: Vec<String>,
    pub status: RunStatus,
    pub limits: RunLimits,
    pub transitions_count: u32,
    pub active_seconds: u64,
    pub cost_usd: CostUsd,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub wall_clock_deadline_at: DateTime<Utc>,
}

/// The [`WorkflowRun`] fields a run list shows, without its definition and
/// prompt.
#[derive(Debug, Clone)]
pub struct RunSummary {
    pub id: RunId,
    pub workflow_id: Option<WorkflowId>,
    pub workflow_name: String,
    pub workflow_sha256: Sha256Hex,
    pub status: RunStatus,
    pub transitions_count: u32,
    pub cost_usd: CostUsd,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl From<WorkflowRun> for RunSummary {
    fn from(run: WorkflowRun) -> Self {
        Self {
            id: run.id,
            workflow_id: run.workflow_id,
            workflow_name: run.workflow_name,
            workflow_sha256: run.workflow_sha256,
            status: run.status,
            transitions_count: run.transitions_count,
            cost_usd: run.cost_usd,
            created_at: run.created_at,
            updated_at: run.updated_at,
        }
    }
}

/// One distinct inline (`workflow_id IS NULL`) workflow definition among
/// the tenant's runs: its identity, its name, and how often it ran. The
/// workflows page and its live stream share this one row shape, so the
/// two count the same snapshots over the same set — unlike scanning the
/// newest N runs, which drops an older inline run behind N saved runs.
#[derive(Debug, Clone)]
pub struct InlineWorkflowSnapshot {
    pub workflow_sha256: Sha256Hex,
    pub workflow_name: String,
    pub runs_count: u64,
    pub latest_run_at: DateTime<Utc>,
}

/// Outcome of an idempotent creation operation, distinguishing a fresh write from a replay.
#[derive(Debug, Clone, PartialEq)]
pub enum IdempotentOutcome<T> {
    Created(T),
    Replayed(T),
}

impl<T> IdempotentOutcome<T> {
    #[must_use]
    pub fn into_inner(self) -> T {
        match self {
            Self::Created(v) | Self::Replayed(v) => v,
        }
    }

    #[must_use]
    pub const fn inner(&self) -> &T {
        match self {
            Self::Created(v) | Self::Replayed(v) => v,
        }
    }
}

/// Source of the workflow definition when creating a new run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RunWorkflowSource {
    /// Inline YAML snapshot supplied directly on the request (unregistered).
    Inline {
        workflow_name: String,
        workflow_yaml: String,
    },
    /// Reference to a saved workflow (latest revision when `revision` is `None`).
    Saved {
        workflow_id: WorkflowId,
        revision: Option<u32>,
    },
}

/// What a new run works on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RunTarget {
    /// A registered repository, reached with its connection's credentials.
    Repository(RepositoryId),
    /// A bare URL, reached with no forge credential.
    Url(String),
}

/// Actor creating a workflow run: either a human Factory user or an
/// admin-configured system automation (schedule, security alert, external source).
#[derive(Debug, Clone)]
pub enum RunCreator<'a> {
    User(&'a AuthContext),
    System {
        tenant_id: uuid::Uuid,
        actor_label: &'a str,
        /// Optional rule/schedule owner blocked from self-approving runs.
        sod_blocked_user_id: Option<uuid::Uuid>,
    },
}

impl<'a> RunCreator<'a> {
    #[must_use]
    pub const fn tenant_id(&self) -> uuid::Uuid {
        match self {
            Self::User(auth) => auth.tenant_id,
            Self::System { tenant_id, .. } => *tenant_id,
        }
    }

    #[must_use]
    pub const fn created_by_user_id(&self) -> Option<uuid::Uuid> {
        match self {
            Self::User(auth) => Some(auth.user_id),
            Self::System { .. } => None,
        }
    }

    #[must_use]
    pub fn actor_label(&self) -> &str {
        match self {
            Self::User(auth) => auth.actor_label(),
            Self::System { actor_label, .. } => actor_label,
        }
    }

    #[must_use]
    pub const fn sod_blocked_user_id(&self) -> Option<uuid::Uuid> {
        match self {
            Self::User(auth) => Some(auth.user_id),
            Self::System {
                sod_blocked_user_id,
                ..
            } => *sod_blocked_user_id,
        }
    }

    #[must_use]
    pub const fn user_auth(&self) -> Option<&'a AuthContext> {
        match self {
            Self::User(auth) => Some(auth),
            Self::System { .. } => None,
        }
    }
}

/// Request to create a new workflow run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateRunRequest {
    pub workflow: RunWorkflowSource,
    pub target: RunTarget,
    pub base_commit_sha: CommitSha,
    pub prompt: String,
    pub verify_command: Vec<String>,
    pub limits: RunLimits,
    /// Tenant LLM connections attached to an inline run.
    pub llm_provider_ids: Vec<uuid::Uuid>,
    /// Tenant MCP servers attached to an inline run.
    pub mcp_server_ids: Vec<uuid::Uuid>,
}

/// Durable schedulable task belonging to a workflow run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkflowTask {
    pub id: TaskId,
    pub run_id: RunId,
    pub state_name: StateName,
    pub visit_index: u32,
    pub status: TaskStatus,
    pub idempotency_policy: IdempotencyPolicy,
    pub input_revision_id: Option<RevisionId>,
    pub output_revision_id: Option<RevisionId>,
    pub input_json: serde_json::Value,
    pub output_json: Option<serde_json::Value>,
    pub lease_owner: Option<WorkerId>,
    pub lease_epoch: LeaseEpoch,
    pub lease_expires_at: Option<DateTime<Utc>>,
    pub next_run_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Claimed task handed to a worker along with its fencing lease.
#[derive(Debug, Clone)]
pub struct ClaimedTask {
    pub run: WorkflowRun,
    /// Tenant owning the run, denormalized so the worker plane
    /// (forge gating, provider resolution) is tenant-aware without
    /// reaching through the run.
    pub tenant_id: uuid::Uuid,
    pub task: WorkflowTask,
    pub input_revision: Option<WorkspaceRevision>,
    pub lease_owner: WorkerId,
    pub lease_epoch: LeaseEpoch,
}

/// Persisted execution intent & outcome for a single attempt of a task.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaskAttempt {
    pub id: AttemptId,
    pub task_id: TaskId,
    /// Unique ordinal over every attempt row of the task (log paths,
    /// display). Attempts that never really failed (pre-flight,
    /// shutdown-cancelled, lease-expired) still advance this number.
    pub attempt_number: u32,
    /// Retry ordinal: 1 + the number of prior attempts that really
    /// failed (`status = failed` with an error kind other than
    /// `PrepareFailed`). `max_attempts` and retry backoff are driven
    /// from this number, so pre-flight/shutdown/lost-lease attempts do
    /// not use up a step's retry budget.
    pub retry_attempt_number: u32,
    pub external_execution_id: ExternalExecutionId,
    pub status: AttemptStatus,
    pub exit_code: Option<i32>,
    pub cost_usd: Option<CostUsd>,
    pub error_kind: Option<AttemptErrorKind>,
    pub started_at: DateTime<Utc>,
    pub finished_at: Option<DateTime<Utc>>,
}
