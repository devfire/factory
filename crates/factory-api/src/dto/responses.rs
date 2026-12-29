use chrono::{DateTime, Utc};
use factory_core::model::{
    ApprovalBinding, ApprovalRequest, ArtifactSummary, RunEvent, RunLimits, RunStatus, WorkflowRun,
    WorkflowTask,
};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use super::{ApprovalStatusDto, HealthStatusDto, IdempotencyPolicyDto, TaskStatusDto};

/// Wire representation of `RunStatus`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum RunStatusResponse {
    Pending,
    Running,
    WaitingApproval { approval_id: Uuid },
    Succeeded,
    Failed { error_code: String, message: String },
    Cancelled,
    TimedOut,
}

impl From<RunStatus> for RunStatusResponse {
    fn from(value: RunStatus) -> Self {
        match value {
            RunStatus::Pending => Self::Pending,
            RunStatus::Running => Self::Running,
            RunStatus::WaitingApproval { approval_id } => Self::WaitingApproval {
                approval_id: approval_id.as_uuid(),
            },
            RunStatus::Succeeded => Self::Succeeded,
            RunStatus::Failed {
                error_code,
                message,
            } => Self::Failed {
                error_code,
                message,
            },
            RunStatus::Cancelled => Self::Cancelled,
            RunStatus::TimedOut => Self::TimedOut,
        }
    }
}

/// Wire representation of `RunLimits`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct RunLimitsResponse {
    pub max_transitions: u32,
    pub max_agent_invocations: u32,
    pub max_repair_iterations: u32,
    pub max_cost_micros_usd: i64,
    pub max_active_seconds: u64,
    pub max_wall_clock_seconds: u64,
}

impl From<RunLimits> for RunLimitsResponse {
    fn from(value: RunLimits) -> Self {
        Self {
            max_transitions: value.max_transitions(),
            max_agent_invocations: value.max_agent_invocations(),
            max_repair_iterations: value.max_repair_iterations(),
            max_cost_micros_usd: value.max_cost_usd().as_micros(),
            max_active_seconds: value.max_active_seconds(),
            max_wall_clock_seconds: value.max_wall_clock_seconds(),
        }
    }
}

/// Wire representation of a `WorkflowRun`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct RunResponse {
    pub id: Uuid,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workflow_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workflow_revision: Option<u32>,
    pub workflow_name: String,
    pub workflow_sha256: String,
    pub repo_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repository_id: Option<Uuid>,
    /// Login of the user who started the run.
    pub requested_by: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub work_item_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub change_request_url: Option<String>,
    pub base_commit_sha: String,
    pub prompt: String,
    pub verify_command: Vec<String>,
    pub status: RunStatusResponse,
    pub limits: RunLimitsResponse,
    pub transitions_count: u32,
    pub active_seconds: u64,
    pub cost_micros_usd: i64,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub wall_clock_deadline_at: DateTime<Utc>,
}

impl From<WorkflowRun> for RunResponse {
    fn from(run: WorkflowRun) -> Self {
        Self {
            id: run.id.as_uuid(),
            workflow_id: run.workflow_id.map(|id| id.as_uuid()),
            workflow_revision: run.workflow_revision,
            workflow_name: run.workflow_name,
            workflow_sha256: run.workflow_sha256.as_str().to_owned(),
            repo_url: run.repo_url,
            repository_id: run.repository_id.map(|id| id.as_uuid()),
            requested_by: run.requested_by,
            work_item_id: run.work_item_id.map(|id| id.as_uuid()),
            change_request_url: run.change_request_url,
            base_commit_sha: run.base_commit_sha.to_string(),
            prompt: run.prompt,
            verify_command: run.verify_command,
            status: run.status.into(),
            limits: run.limits.into(),
            transitions_count: run.transitions_count,
            active_seconds: run.active_seconds,
            cost_micros_usd: run.cost_usd.as_micros(),
            created_at: run.created_at,
            updated_at: run.updated_at,
            wall_clock_deadline_at: run.wall_clock_deadline_at,
        }
    }
}

/// Response body for `GET /v1/runs`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct RunListResponse {
    pub runs: Vec<RunResponse>,
    pub next_cursor: Option<String>,
}

use crate::dto::task_logs::{
    TaskDiagnosticsResponse, build_task_diagnostics, build_task_diagnostics_with_attempts,
};

/// Wire representation of a `WorkflowTask`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct TaskResponse {
    pub id: Uuid,
    pub run_id: Uuid,
    pub state_name: String,
    pub visit_index: u32,
    pub status: TaskStatusDto,
    pub idempotency_policy: IdempotencyPolicyDto,
    pub input_revision_id: Option<Uuid>,
    pub output_revision_id: Option<Uuid>,
    pub lease_owner: Option<String>,
    pub lease_epoch: i64,
    pub lease_expires_at: Option<DateTime<Utc>>,
    pub next_run_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub diagnostics: TaskDiagnosticsResponse,
}

impl TaskResponse {
    /// Builds a wire task response with bounded previews and discoverable log metadata.
    #[must_use]
    pub fn from_task_and_artifacts(
        task: WorkflowTask,
        task_artifacts: &[&ArtifactSummary],
    ) -> Self {
        let diagnostics = build_task_diagnostics(&task, task_artifacts);
        Self::from_diagnostics(task, diagnostics)
    }

    /// Builds a wire task response including the task's persisted attempts.
    #[must_use]
    pub fn from_task_with_attempts(
        task: WorkflowTask,
        task_artifacts: &[&ArtifactSummary],
        task_attempts: &[factory_core::model::TaskAttempt],
    ) -> Self {
        let diagnostics =
            build_task_diagnostics_with_attempts(&task, task_artifacts, task_attempts);
        Self::from_diagnostics(task, diagnostics)
    }

    fn from_diagnostics(task: WorkflowTask, diagnostics: TaskDiagnosticsResponse) -> Self {
        Self {
            id: task.id.as_uuid(),
            run_id: task.run_id.as_uuid(),
            state_name: task.state_name.as_str().to_owned(),
            visit_index: task.visit_index,
            status: task.status.into(),
            idempotency_policy: task.idempotency_policy.into(),
            input_revision_id: task.input_revision_id.map(|r| r.as_uuid()),
            output_revision_id: task.output_revision_id.map(|r| r.as_uuid()),
            lease_owner: task.lease_owner.map(|w| w.as_str().to_owned()),
            lease_epoch: task.lease_epoch.as_i64(),
            lease_expires_at: task.lease_expires_at,
            next_run_at: task.next_run_at,
            created_at: task.created_at,
            updated_at: task.updated_at,
            diagnostics,
        }
    }
}

impl From<WorkflowTask> for TaskResponse {
    fn from(task: WorkflowTask) -> Self {
        Self::from_task_and_artifacts(task, &[])
    }
}

/// Wire representation of `ApprovalBinding`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ApprovalBindingResponse {
    pub plan_artifact_id: Uuid,
    pub plan_sha256: String,
    pub base_commit_sha: String,
    pub workflow_sha256: String,
}

impl From<ApprovalBinding> for ApprovalBindingResponse {
    fn from(b: ApprovalBinding) -> Self {
        Self {
            plan_artifact_id: b.plan_artifact_id.as_uuid(),
            plan_sha256: b.plan_sha256.as_str().to_owned(),
            base_commit_sha: b.base_commit_sha.to_string(),
            workflow_sha256: b.workflow_sha256.as_str().to_owned(),
        }
    }
}

/// Wire representation of `ApprovalRequest`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ApprovalResponse {
    pub id: Uuid,
    pub run_id: Uuid,
    pub task_id: Uuid,
    pub binding: ApprovalBindingResponse,
    pub prompt: String,
    pub status: ApprovalStatusDto,
    pub reviewer: Option<String>,
    pub feedback: Option<String>,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub resolved_at: Option<DateTime<Utc>>,
}

impl From<ApprovalRequest> for ApprovalResponse {
    fn from(a: ApprovalRequest) -> Self {
        Self {
            id: a.id.as_uuid(),
            run_id: a.run_id.as_uuid(),
            task_id: a.task_id.as_uuid(),
            binding: a.binding.into(),
            prompt: a.prompt,
            status: a.status.into(),
            reviewer: a.reviewer,
            feedback: a.feedback,
            created_at: a.created_at,
            expires_at: a.expires_at,
            resolved_at: a.resolved_at,
        }
    }
}

/// Response body for `GET /v1/runs/{run_id}`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct RunDetailResponse {
    pub run: RunResponse,
    pub tasks: Vec<TaskResponse>,
    pub latest_approval: Option<ApprovalResponse>,
}

/// One workflow `command` state resolved exactly as it will execute.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct EffectiveCommandResponse {
    pub state_name: String,
    pub argv: Vec<String>,
    pub env: std::collections::BTreeMap<String, String>,
}

impl From<factory_core::dsl_exec::EffectiveCommand> for EffectiveCommandResponse {
    fn from(c: factory_core::dsl_exec::EffectiveCommand) -> Self {
        Self {
            state_name: c.state_name,
            argv: c.argv,
            env: c.env,
        }
    }
}

/// Response body for `GET /v1/runs/{run_id}/plan`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct PlanResponse {
    /// Latest approval request; null if the run never requested one.
    pub approval: Option<ApprovalResponse>,
    pub sha256: String,
    pub content_type: String,
    /// Lossy UTF-8 rendering of `plan.md`; exact raw bytes are available via the artifact download endpoint.
    pub body_utf8: String,
    /// Canonical SHA-256 of the exact workflow revision bound to this run.
    pub workflow_sha256: String,
    /// Saved workflow revision number, when the run came from a saved workflow.
    pub workflow_revision: Option<u32>,
    /// Exact workflow YAML snapshotted on the run at creation.
    pub workflow_yaml: String,
    /// Effective command argv and env for every command state, resolved on
    /// the host so reviewers can compare them against the plan.
    pub effective_commands: Vec<EffectiveCommandResponse>,
}

/// Wire representation of an `ArtifactSummary` (no binary payload).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ArtifactSummaryResponse {
    pub id: Uuid,
    pub run_id: Uuid,
    pub task_id: Uuid,
    pub logical_path: String,
    pub content_type: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub created_at: DateTime<Utc>,
}

impl From<ArtifactSummary> for ArtifactSummaryResponse {
    fn from(a: ArtifactSummary) -> Self {
        Self {
            id: a.id.as_uuid(),
            run_id: a.run_id.as_uuid(),
            task_id: a.task_id.as_uuid(),
            logical_path: a.logical_path.as_str(),
            content_type: a.content_type,
            sha256: a.sha256.as_str().to_owned(),
            size_bytes: a.size_bytes,
            created_at: a.created_at,
        }
    }
}

/// Response body for `GET /v1/runs/{run_id}/artifacts`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ArtifactListResponse {
    pub artifacts: Vec<ArtifactSummaryResponse>,
}

/// Wire representation of a `RunEvent`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct EventResponse {
    pub seq: i64,
    pub run_id: Uuid,
    pub task_id: Option<Uuid>,
    pub event_type: String,
    #[schema(value_type = Object)]
    pub payload_json: serde_json::Value,
    pub created_at: DateTime<Utc>,
}

impl From<RunEvent> for EventResponse {
    fn from(e: RunEvent) -> Self {
        Self {
            seq: e.seq,
            run_id: e.run_id.as_uuid(),
            task_id: e.task_id.map(|t| t.as_uuid()),
            event_type: e.event_type.as_str().to_owned(),
            payload_json: e.payload_json,
            created_at: e.created_at,
        }
    }
}

/// Response body for `GET /v1/runs/{run_id}/events`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct EventListResponse {
    pub events: Vec<EventResponse>,
    pub next_after_seq: i64,
    pub has_more: bool,
}

/// Data of the `done` event closing a run's event stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct RunStreamDoneResponse {
    pub run_id: Uuid,
    /// Sequence number of the last event delivered.
    pub seq: i64,
}

/// Name of the SSE events carrying an [`EventResponse`].
pub const RUN_STREAM_EVENT: &str = "run_event";
/// Name of the SSE event carrying a [`RunStreamDoneResponse`].
/// SSE event name of a live snapshot stream.
pub const SNAPSHOT_STREAM_EVENT: &str = "snapshot";
pub const RUN_STREAM_DONE: &str = "done";

/// Health probe response body for `/healthz` and `/readyz`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct HealthResponse {
    pub status: HealthStatusDto,
}

/// Response body for `POST /v1/workflows/validate`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ValidateWorkflowApiResponse {
    pub valid: bool,
    pub name: String,
    pub start_at: String,
    pub state_count: usize,
    pub canonical_sha256: String,
}
