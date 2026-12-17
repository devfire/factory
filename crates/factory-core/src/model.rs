use crate::error::{DomainError, ParseEnumError};
use crate::ids::{
    ApprovalId, ArtifactId, AttemptId, ExternalExecutionId, LeaseEpoch, RelativeArtifactPath,
    RevisionId, RunId, Sha256Hex, StateName, TaskId, WorkerId,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::time::Duration;

/// Maximum single artifact size stored in PostgreSQL BYTEA (10 MiB).
pub const MAX_ARTIFACT_BYTES: usize = 10 * 1024 * 1024;

/// High-level status of a workflow run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RunStatus {
    Pending,
    Running,
    WaitingApproval { approval_id: ApprovalId },
    Succeeded,
    Failed { error_code: String, message: String },
    Cancelled,
    TimedOut,
}

impl RunStatus {
    #[must_use]
    pub const fn as_db_str(&self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Running => "running",
            Self::WaitingApproval { .. } => "waiting_approval",
            Self::Succeeded => "succeeded",
            Self::Failed { .. } => "failed",
            Self::Cancelled => "cancelled",
            Self::TimedOut => "timed_out",
        }
    }
}

/// Durable task status in PostgreSQL.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TaskStatus {
    Blocked,
    Ready,
    Running,
    WaitingApproval,
    Succeeded,
    Failed,
    RetryScheduled,
    Recovering,
    OutcomeUnknown,
    Cancelled,
}

impl TaskStatus {
    #[must_use]
    pub const fn as_db_str(self) -> &'static str {
        match self {
            Self::Blocked => "blocked",
            Self::Ready => "ready",
            Self::Running => "running",
            Self::WaitingApproval => "waiting_approval",
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::RetryScheduled => "retry_scheduled",
            Self::Recovering => "recovering",
            Self::OutcomeUnknown => "outcome_unknown",
            Self::Cancelled => "cancelled",
        }
    }
}

impl TryFrom<&str> for TaskStatus {
    type Error = ParseEnumError;

    fn try_from(s: &str) -> Result<Self, Self::Error> {
        match s {
            "blocked" => Ok(Self::Blocked),
            "ready" => Ok(Self::Ready),
            "running" => Ok(Self::Running),
            "waiting_approval" => Ok(Self::WaitingApproval),
            "succeeded" => Ok(Self::Succeeded),
            "failed" => Ok(Self::Failed),
            "retry_scheduled" => Ok(Self::RetryScheduled),
            "recovering" => Ok(Self::Recovering),
            "outcome_unknown" => Ok(Self::OutcomeUnknown),
            "cancelled" => Ok(Self::Cancelled),
            other => Err(ParseEnumError {
                kind: "task_status",
                value: other.to_owned(),
            }),
        }
    }
}

/// Whether a task can be safely re-executed if a worker crashes mid-attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum IdempotencyPolicy {
    /// Safe to repeat if a worker crashes (e.g., planning, implementing on a fresh worktree, verifying).
    SafeToRepeat,
    /// External side effect that cannot be blindly repeated (e.g., publishing a PR).
    RequiresReconciliation,
}

impl IdempotencyPolicy {
    #[must_use]
    pub const fn as_db_str(self) -> &'static str {
        match self {
            Self::SafeToRepeat => "safe_to_repeat",
            Self::RequiresReconciliation => "requires_reconciliation",
        }
    }

    #[must_use]
    pub const fn from_dsl(mode: factory_dsl::IdempotencyMode) -> Self {
        match mode {
            factory_dsl::IdempotencyMode::SafeToRepeat => Self::SafeToRepeat,
            factory_dsl::IdempotencyMode::RequiresReconciliation => Self::RequiresReconciliation,
        }
    }
}

impl TryFrom<&str> for IdempotencyPolicy {
    type Error = ParseEnumError;

    fn try_from(s: &str) -> Result<Self, Self::Error> {
        match s {
            "safe_to_repeat" => Ok(Self::SafeToRepeat),
            "requires_reconciliation" => Ok(Self::RequiresReconciliation),
            other => Err(ParseEnumError {
                kind: "idempotency_policy",
                value: other.to_owned(),
            }),
        }
    }
}

/// How the input workspace revision is mounted into the sandbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WorkspaceMode {
    /// Read-only mount of the input revision; outputs go to `/out`.
    ReadOnly,
    /// Ephemeral writable git worktree checked out from the input revision; commits become an output revision.
    WritableWorktree,
}

/// Network isolation policy for the bubblewrap sandbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum NetworkAccess {
    /// `--unshare-net` with no proxy bridge (offline: verification/lint/test steps).
    Disabled,
    /// `--unshare-net` plus a bridged credential-proxy port: LLM provider
    /// routes and operator-allowlisted egress endpoints only; no direct
    /// network access from the sandbox.
    Enabled,
}

/// Durable execution status of a single task attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AttemptStatus {
    Running,
    Completed,
    Failed,
    LeaseExpired,
}

impl AttemptStatus {
    #[must_use]
    pub const fn as_db_str(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::LeaseExpired => "lease_expired",
        }
    }
}

impl TryFrom<&str> for AttemptStatus {
    type Error = ParseEnumError;

    fn try_from(s: &str) -> Result<Self, Self::Error> {
        match s {
            "running" => Ok(Self::Running),
            "completed" => Ok(Self::Completed),
            "failed" => Ok(Self::Failed),
            "lease_expired" => Ok(Self::LeaseExpired),
            other => Err(ParseEnumError {
                kind: "attempt_status",
                value: other.to_owned(),
            }),
        }
    }
}

/// Classification of why a task attempt failed before or during execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AttemptErrorKind {
    BudgetExceeded,
    PrepareFailed,
    HarnessError,
}

impl AttemptErrorKind {
    #[must_use]
    pub const fn as_db_str(self) -> &'static str {
        match self {
            Self::BudgetExceeded => "BudgetExceeded",
            Self::PrepareFailed => "PrepareFailed",
            Self::HarnessError => "HarnessError",
        }
    }
}

impl TryFrom<&str> for AttemptErrorKind {
    type Error = ParseEnumError;

    fn try_from(s: &str) -> Result<Self, Self::Error> {
        match s {
            "BudgetExceeded" => Ok(Self::BudgetExceeded),
            "PrepareFailed" => Ok(Self::PrepareFailed),
            "HarnessError" => Ok(Self::HarnessError),
            other => Err(ParseEnumError {
                kind: "attempt_error_kind",
                value: other.to_owned(),
            }),
        }
    }
}

/// Non-negative USD monetary amount stored as exact integer micro-USD (`1 USD = 1_000_000`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "i64", into = "i64")]
pub struct CostUsd(i64);

impl CostUsd {
    pub const ZERO: Self = Self(0);
    pub const MICROS_PER_USD: i64 = 1_000_000;
    const MAX_F64_USD: f64 = 9_000_000_000_000.0;

    /// Constructs a `CostUsd` from whole US dollars (`u32` cannot overflow `i64` micro-USD).
    #[must_use]
    pub const fn from_usd_whole(dollars: u32) -> Self {
        Self((dollars as i64) * Self::MICROS_PER_USD)
    }

    /// Constructs a `CostUsd` from non-negative micro-USD.
    pub fn try_from_micros(micros: i64) -> Result<Self, DomainError> {
        if micros < 0 {
            return Err(DomainError::InvalidCost {
                reason: format!("cost micro-USD must be non-negative, got {micros}"),
            });
        }
        Ok(Self(micros))
    }

    /// Converts a finite, non-negative USD `f64` from an external boundary (CLI / `omp` stdout)
    /// into exact micro-USD, rounding to the nearest micro-USD.
    pub fn try_from_usd_f64(usd: f64) -> Result<Self, DomainError> {
        if !usd.is_finite() || usd < 0.0 || usd > Self::MAX_F64_USD {
            return Err(DomainError::InvalidCost {
                reason: format!(
                    "cost_usd must be finite and in [0.0, {}], got {usd}",
                    Self::MAX_F64_USD
                ),
            });
        }
        let scaled = (usd * (Self::MICROS_PER_USD as f64)).round();
        #[allow(clippy::cast_possible_truncation)]
        let micros = scaled as i64;
        Self::try_from_micros(micros)
    }

    #[must_use]
    pub const fn as_micros(self) -> i64 {
        self.0
    }

    #[must_use]
    pub const fn is_zero(self) -> bool {
        self.0 == 0
    }

    #[must_use]
    pub const fn checked_add(self, rhs: Self) -> Option<Self> {
        match self.0.checked_add(rhs.0) {
            Some(v) => Some(Self(v)),
            None => None,
        }
    }

    #[must_use]
    pub const fn saturating_add(self, rhs: Self) -> Self {
        Self(self.0.saturating_add(rhs.0))
    }

    #[must_use]
    pub const fn saturating_sub(self, rhs: Self) -> Self {
        let diff = self.0.saturating_sub(rhs.0);
        Self(if diff < 0 { 0 } else { diff })
    }
}

impl TryFrom<i64> for CostUsd {
    type Error = DomainError;

    fn try_from(micros: i64) -> Result<Self, Self::Error> {
        Self::try_from_micros(micros)
    }
}

impl From<CostUsd> for i64 {
    fn from(cost: CostUsd) -> Self {
        cost.0
    }
}

impl std::iter::Sum for CostUsd {
    fn sum<I: Iterator<Item = Self>>(iter: I) -> Self {
        iter.fold(Self::ZERO, Self::saturating_add)
    }
}

impl std::fmt::Display for CostUsd {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let ten_thousandths = self.0.saturating_add(50) / 100;
        let whole = ten_thousandths / 10_000;
        let frac = ten_thousandths % 10_000;
        write!(f, "{whole}.{frac:04}")
    }
}

/// Finite resource budgets enforced per workflow run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawRunLimits")]
pub struct RunLimits {
    max_transitions: u32,
    max_agent_invocations: u32,
    max_repair_iterations: u32,
    max_cost_usd: CostUsd,
    max_active_seconds: u64,
    max_wall_clock_seconds: u64,
}

// Stored in PostgreSQL `limits_json`; intentionally omits `deny_unknown_fields`
// for forward compatibility with stored rows across schema additions.
#[derive(Deserialize)]
struct RawRunLimits {
    max_transitions: u32,
    max_agent_invocations: u32,
    max_repair_iterations: u32,
    max_cost_usd: CostUsd,
    max_active_seconds: u64,
    max_wall_clock_seconds: u64,
}

impl TryFrom<RawRunLimits> for RunLimits {
    type Error = DomainError;

    fn try_from(raw: RawRunLimits) -> Result<Self, Self::Error> {
        Self::new(
            raw.max_transitions,
            raw.max_agent_invocations,
            raw.max_repair_iterations,
            raw.max_cost_usd,
            raw.max_active_seconds,
            raw.max_wall_clock_seconds,
        )
    }
}

impl RunLimits {
    pub const MAX_TRANSITIONS_CAP: u32 = 1000;
    pub const MAX_AGENT_INVOCATIONS_CAP: u32 = 200;
    pub const MAX_REPAIR_ITERATIONS_CAP: u32 = 50;
    pub const MAX_COST_USD_CAP: CostUsd = CostUsd::from_usd_whole(10_000);
    pub const MAX_ACTIVE_SECONDS_CAP: u64 = 86_400;
    pub const MAX_WALL_CLOCK_SECONDS_CAP: u64 = 2_592_000;

    /// Constructs validated run limits, enforcing finite positive bounds and upper caps.
    pub fn new(
        max_transitions: u32,
        max_agent_invocations: u32,
        max_repair_iterations: u32,
        max_cost_usd: CostUsd,
        max_active_seconds: u64,
        max_wall_clock_seconds: u64,
    ) -> Result<Self, DomainError> {
        if max_transitions == 0 || max_transitions > Self::MAX_TRANSITIONS_CAP {
            return Err(DomainError::InvalidRunLimits {
                reason: format!(
                    "max_transitions must be in 1..={}",
                    Self::MAX_TRANSITIONS_CAP
                ),
            });
        }
        if max_agent_invocations == 0 || max_agent_invocations > Self::MAX_AGENT_INVOCATIONS_CAP {
            return Err(DomainError::InvalidRunLimits {
                reason: format!(
                    "max_agent_invocations must be in 1..={}",
                    Self::MAX_AGENT_INVOCATIONS_CAP
                ),
            });
        }
        if max_repair_iterations > Self::MAX_REPAIR_ITERATIONS_CAP {
            return Err(DomainError::InvalidRunLimits {
                reason: format!(
                    "max_repair_iterations must be in 0..={}",
                    Self::MAX_REPAIR_ITERATIONS_CAP
                ),
            });
        }
        if max_cost_usd.is_zero() || max_cost_usd > Self::MAX_COST_USD_CAP {
            return Err(DomainError::InvalidRunLimits {
                reason: format!(
                    "max_cost_usd must be in ($0.0000, ${}]",
                    Self::MAX_COST_USD_CAP
                ),
            });
        }
        if max_active_seconds == 0 || max_active_seconds > Self::MAX_ACTIVE_SECONDS_CAP {
            return Err(DomainError::InvalidRunLimits {
                reason: format!(
                    "max_active_seconds must be in 1..={}",
                    Self::MAX_ACTIVE_SECONDS_CAP
                ),
            });
        }
        if max_wall_clock_seconds == 0 || max_wall_clock_seconds > Self::MAX_WALL_CLOCK_SECONDS_CAP
        {
            return Err(DomainError::InvalidRunLimits {
                reason: format!(
                    "max_wall_clock_seconds must be in 1..={}",
                    Self::MAX_WALL_CLOCK_SECONDS_CAP
                ),
            });
        }

        Ok(Self {
            max_transitions,
            max_agent_invocations,
            max_repair_iterations,
            max_cost_usd,
            max_active_seconds,
            max_wall_clock_seconds,
        })
    }

    pub fn builder() -> RunLimitsBuilder {
        RunLimitsBuilder::default()
    }

    #[must_use]
    pub const fn max_transitions(&self) -> u32 {
        self.max_transitions
    }

    #[must_use]
    pub const fn max_agent_invocations(&self) -> u32 {
        self.max_agent_invocations
    }

    #[must_use]
    pub const fn max_repair_iterations(&self) -> u32 {
        self.max_repair_iterations
    }

    #[must_use]
    pub const fn max_cost_usd(&self) -> CostUsd {
        self.max_cost_usd
    }

    #[must_use]
    pub const fn max_active_seconds(&self) -> u64 {
        self.max_active_seconds
    }

    #[must_use]
    pub const fn max_wall_clock_seconds(&self) -> u64 {
        self.max_wall_clock_seconds
    }
}

impl Default for RunLimits {
    fn default() -> Self {
        Self {
            max_transitions: 50,
            max_agent_invocations: 10,
            max_repair_iterations: 3,
            max_cost_usd: CostUsd::from_usd_whole(25),
            max_active_seconds: 7200,
            max_wall_clock_seconds: 172_800,
        }
    }
}

/// Builder for [`RunLimits`] initialized with default budgets; validated on [`Self::build`].
#[derive(Debug, Clone)]
#[must_use = "call .build() to validate and construct RunLimits"]
pub struct RunLimitsBuilder {
    max_transitions: u32,
    max_agent_invocations: u32,
    max_repair_iterations: u32,
    max_cost_usd: CostUsd,
    max_active_seconds: u64,
    max_wall_clock_seconds: u64,
}

impl Default for RunLimitsBuilder {
    fn default() -> Self {
        let RunLimits {
            max_transitions,
            max_agent_invocations,
            max_repair_iterations,
            max_cost_usd,
            max_active_seconds,
            max_wall_clock_seconds,
        } = RunLimits::default();
        Self {
            max_transitions,
            max_agent_invocations,
            max_repair_iterations,
            max_cost_usd,
            max_active_seconds,
            max_wall_clock_seconds,
        }
    }
}

impl RunLimitsBuilder {
    pub const fn max_transitions(mut self, value: u32) -> Self {
        self.max_transitions = value;
        self
    }

    pub const fn max_agent_invocations(mut self, value: u32) -> Self {
        self.max_agent_invocations = value;
        self
    }

    pub const fn max_repair_iterations(mut self, value: u32) -> Self {
        self.max_repair_iterations = value;
        self
    }

    pub const fn max_cost_usd(mut self, value: CostUsd) -> Self {
        self.max_cost_usd = value;
        self
    }

    pub const fn max_active_seconds(mut self, value: u64) -> Self {
        self.max_active_seconds = value;
        self
    }

    pub const fn max_wall_clock_seconds(mut self, value: u64) -> Self {
        self.max_wall_clock_seconds = value;
        self
    }

    pub fn build(self) -> Result<RunLimits, DomainError> {
        RunLimits::new(
            self.max_transitions,
            self.max_agent_invocations,
            self.max_repair_iterations,
            self.max_cost_usd,
            self.max_active_seconds,
            self.max_wall_clock_seconds,
        )
    }
}

/// Durable workflow run record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkflowRun {
    pub id: RunId,
    pub workflow_name: String,
    pub workflow_yaml: String,
    pub workflow_sha256: Sha256Hex,
    pub repo_url: String,
    pub base_commit_sha: String,
    pub prompt: String,
    pub verify_command: Vec<String>,
    pub model: Option<String>,
    pub status: RunStatus,
    pub limits: RunLimits,
    pub transitions_count: u32,
    pub active_seconds: u64,
    pub cost_usd: CostUsd,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub wall_clock_deadline_at: DateTime<Utc>,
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

/// Request to create a new workflow run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateRunRequest {
    pub workflow_name: String,
    pub workflow_yaml: String,
    pub repo_url: String,
    pub base_commit_sha: String,
    pub prompt: String,
    pub verify_command: Vec<String>,
    pub model: Option<String>,
    pub limits: RunLimits,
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
    pub attempt_number: u32,
    pub external_execution_id: ExternalExecutionId,
    pub status: AttemptStatus,
    pub exit_code: Option<i32>,
    pub cost_usd: Option<CostUsd>,
    pub error_kind: Option<AttemptErrorKind>,
    pub started_at: DateTime<Utc>,
    pub finished_at: Option<DateTime<Utc>>,
}

/// Cryptographic binding of an approval to exact plan + repo + workflow inputs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalBinding {
    pub plan_artifact_id: ArtifactId,
    pub plan_sha256: Sha256Hex,
    pub base_commit_sha: String,
    pub workflow_sha256: Sha256Hex,
}

/// Status of a human-in-the-loop approval gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ApprovalStatus {
    Pending,
    Approved,
    Rejected,
    TimedOut,
}

impl ApprovalStatus {
    #[must_use]
    pub const fn as_db_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Approved => "approved",
            Self::Rejected => "rejected",
            Self::TimedOut => "timed_out",
        }
    }
}

impl TryFrom<&str> for ApprovalStatus {
    type Error = ParseEnumError;

    fn try_from(s: &str) -> Result<Self, Self::Error> {
        match s {
            "pending" => Ok(Self::Pending),
            "approved" => Ok(Self::Approved),
            "rejected" => Ok(Self::Rejected),
            "timed_out" => Ok(Self::TimedOut),
            other => Err(ParseEnumError {
                kind: "approval_status",
                value: other.to_owned(),
            }),
        }
    }
}

/// Decision submitted by an approver.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ApprovalDecision {
    Approve { comment: Option<String> },
    Reject { feedback: String },
}

/// Durable human approval gate record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalRequest {
    pub id: ApprovalId,
    pub run_id: RunId,
    pub task_id: TaskId,
    pub binding: ApprovalBinding,
    pub prompt: String,
    pub status: ApprovalStatus,
    pub reviewer: Option<String>,
    pub feedback: Option<String>,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub resolved_at: Option<DateTime<Utc>>,
}

/// Immutable workspace revision (Git ref / commit SHA).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceRevision {
    pub id: RevisionId,
    pub run_id: RunId,
    pub repo_url: String,
    pub base_commit_sha: String,
    pub revision_ref: String,
    pub parent_revision_id: Option<RevisionId>,
    pub created_by_task_id: Option<TaskId>,
    pub created_at: DateTime<Utc>,
}

/// Metadata of a content-addressed immutable artifact without its binary payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactSummary {
    pub id: ArtifactId,
    pub run_id: RunId,
    pub task_id: TaskId,
    pub logical_path: RelativeArtifactPath,
    pub content_type: String,
    pub sha256: Sha256Hex,
    pub size_bytes: u64,
    pub created_at: DateTime<Utc>,
}

/// Metadata + payload of a content-addressed immutable artifact.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Artifact {
    pub id: ArtifactId,
    pub run_id: RunId,
    pub task_id: TaskId,
    pub logical_path: RelativeArtifactPath,
    pub content_type: String,
    pub sha256: Sha256Hex,
    pub body: Vec<u8>,
    pub created_at: DateTime<Utc>,
}

/// Append-only transactional audit/history event.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunEvent {
    pub seq: i64,
    pub run_id: RunId,
    pub task_id: Option<TaskId>,
    pub event_type: String,
    pub payload_json: serde_json::Value,
    pub created_at: DateTime<Utc>,
}

/// What a harness invocation should execute inside the sandbox.
#[derive(Debug, Clone)]
pub enum HarnessCommand {
    /// Run `omp` in headless YOLO mode (`omp -p --approval-mode=yolo --mode=json --no-pty ...`).
    OmpYolo {
        prompt: String,
        /// Required model selector; workflows that omit it never parse.
        model: String,
        max_cost_usd: CostUsd,
        max_time: Duration,
        output_schema: Option<String>,
    },
    /// Run a direct command array (e.g., `["cargo", "test", "--all-targets"]`).
    Command { argv: Vec<String> },
}

/// Input specification passed to `HarnessRunner::execute`.
#[derive(Debug, Clone)]
pub struct HarnessRequest {
    pub run_id: RunId,
    pub task_id: TaskId,
    pub external_id: ExternalExecutionId,
    pub repo_url: String,
    pub input_commit_or_ref: String,
    pub workspace_mode: WorkspaceMode,
    pub network_access: NetworkAccess,
    pub command: HarnessCommand,
    /// Optional read-only input files materialized into `/in/<path>` (e.g. approved `plan.md`).
    pub input_files: Vec<(RelativeArtifactPath, Vec<u8>)>,
    /// Relative paths expected inside `/out` to collect as artifacts.
    pub expected_output_artifacts: Vec<RelativeArtifactPath>,
    /// If set, push resulting commits to this Git ref on `repo_url` (for `WritableWorktree`).
    pub publish_revision_ref: Option<String>,
}

/// Output collected from a completed sandbox invocation (distinguished from `HarnessError`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaskOutcome {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub cost_usd: Option<CostUsd>,
    pub structured_output: Option<serde_json::Value>,
    pub collected_artifacts: Vec<(RelativeArtifactPath, Vec<u8>)>,
    /// Set when `WritableWorktree` produced a new commit and pushed it to a revision ref.
    pub output_revision_ref: Option<String>,
    pub output_commit_sha: Option<String>,
}

/// Observed state of an external execution (for crash recovery / orphan sweeping).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExternalExecutionState {
    Running { external_id: ExternalExecutionId },
    Exited { external_id: ExternalExecutionId, exit_code: i32 },
}

/// Bounded exponential-backoff retry policy with full jitter.
#[derive(Debug, Clone, PartialEq)]
pub struct RetryPolicy {
    pub max_attempts: u32,
    pub initial_interval: Duration,
    pub max_interval: Duration,
    pub backoff_multiplier: f64,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_attempts: 3,
            initial_interval: Duration::from_secs(5),
            max_interval: Duration::from_secs(60),
            backoff_multiplier: 2.0,
        }
    }
}

impl RetryPolicy {
    /// Computes capped exponential backoff with full jitter (`unit_random` in `[0.0, 1.0]`).
    #[must_use]
    pub fn backoff_with_unit_jitter(&self, attempt_number: u32, unit_random: f64) -> Duration {
        let exp = i32::try_from(attempt_number.saturating_sub(1)).unwrap_or(i32::MAX);
        let mult = self.backoff_multiplier.max(1.0).powi(exp);
        let base_secs = (self.initial_interval.as_secs_f64() * mult)
            .min(self.max_interval.as_secs_f64())
            .max(0.0);
        let jittered = base_secs * unit_random.clamp(0.0, 1.0);
        Duration::from_secs_f64(if jittered.is_finite() { jittered } else { 0.0 })
    }

    /// Computes capped exponential backoff using OS-backed entropy (`Uuid::new_v4`).
    #[must_use]
    pub fn next_delay(&self, attempt_number: u32) -> Duration {
        let raw = u32::try_from(uuid::Uuid::new_v4().as_u128() & 0xFFFF_FFFF).unwrap_or(0);
        let unit = f64::from(raw) / f64::from(u32::MAX);
        self.backoff_with_unit_jitter(attempt_number, unit)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn run_limits_rejects_invalid_values() {
        let invalid = [
            RunLimits::builder().max_transitions(0).build(),
            RunLimits::builder()
                .max_transitions(RunLimits::MAX_TRANSITIONS_CAP + 1)
                .build(),
            RunLimits::builder().max_agent_invocations(0).build(),
            RunLimits::builder()
                .max_agent_invocations(RunLimits::MAX_AGENT_INVOCATIONS_CAP + 1)
                .build(),
            RunLimits::builder()
                .max_repair_iterations(RunLimits::MAX_REPAIR_ITERATIONS_CAP + 1)
                .build(),
            RunLimits::builder().max_cost_usd(CostUsd::ZERO).build(),
            RunLimits::builder()
                .max_cost_usd(
                    RunLimits::MAX_COST_USD_CAP
                        .checked_add(CostUsd::try_from_micros(1).unwrap())
                        .unwrap(),
                )
                .build(),
            RunLimits::builder().max_active_seconds(0).build(),
            RunLimits::builder()
                .max_active_seconds(RunLimits::MAX_ACTIVE_SECONDS_CAP + 1)
                .build(),
            RunLimits::builder().max_wall_clock_seconds(0).build(),
            RunLimits::builder()
                .max_wall_clock_seconds(RunLimits::MAX_WALL_CLOCK_SECONDS_CAP + 1)
                .build(),
        ];
        for res in invalid {
            assert!(matches!(res, Err(DomainError::InvalidRunLimits { .. })));
        }

        let bad_json = r#"{"max_transitions":0,"max_agent_invocations":10,"max_repair_iterations":3,"max_cost_usd":25000000,"max_active_seconds":7200,"max_wall_clock_seconds":172800}"#;
        assert!(serde_json::from_str::<RunLimits>(bad_json).is_err());
    }

    #[test]
    fn run_limits_accepts_boundaries_and_roundtrips_serde() {
        let min = RunLimits::new(1, 1, 0, CostUsd::try_from_micros(10_000).unwrap(), 1, 1).unwrap();
        assert_eq!(min.max_repair_iterations(), 0);

        let max = RunLimits::new(
            RunLimits::MAX_TRANSITIONS_CAP,
            RunLimits::MAX_AGENT_INVOCATIONS_CAP,
            RunLimits::MAX_REPAIR_ITERATIONS_CAP,
            RunLimits::MAX_COST_USD_CAP,
            RunLimits::MAX_ACTIVE_SECONDS_CAP,
            RunLimits::MAX_WALL_CLOCK_SECONDS_CAP,
        )
        .unwrap();
        let json = serde_json::to_string(&max).unwrap();
        assert_eq!(serde_json::from_str::<RunLimits>(&json).unwrap(), max);
    }

    #[test]
    fn cost_usd_is_integer_exact_and_rejects_invalid() {
        let tenth = CostUsd::try_from_usd_f64(0.1).unwrap();
        let sum: CostUsd = [tenth, tenth, tenth].into_iter().sum();
        assert_eq!(sum, CostUsd::try_from_usd_f64(0.3).unwrap());
        assert_eq!(sum.to_string(), "0.3000");
        assert_eq!(sum.saturating_sub(tenth).as_micros(), 200_000);
        assert!(CostUsd::try_from_micros(-1).is_err());
        assert!(CostUsd::try_from_usd_f64(-0.01).is_err());
        assert!(CostUsd::try_from_usd_f64(f64::NAN).is_err());
        assert!(CostUsd::try_from_usd_f64(f64::INFINITY).is_err());
        assert!(serde_json::from_str::<CostUsd>("-5").is_err());
    }

    #[test]
    fn attempt_enums_roundtrip_db_strings() {
        for s in [
            AttemptStatus::Running,
            AttemptStatus::Completed,
            AttemptStatus::Failed,
            AttemptStatus::LeaseExpired,
        ] {
            assert_eq!(AttemptStatus::try_from(s.as_db_str()).unwrap(), s);
        }
        assert!(AttemptStatus::try_from("bogus").is_err());

        for k in [
            AttemptErrorKind::BudgetExceeded,
            AttemptErrorKind::PrepareFailed,
            AttemptErrorKind::HarnessError,
        ] {
            assert_eq!(AttemptErrorKind::try_from(k.as_db_str()).unwrap(), k);
        }
        assert!(AttemptErrorKind::try_from("bogus").is_err());
    }
}
