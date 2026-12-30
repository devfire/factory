use crate::ids::ApprovalId;
use factory_dsl::TaskErrorCode;
use serde::{Deserialize, Serialize};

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
    /// Non-terminal statuses as DB strings: the single source for every SQL
    /// status list over `workflow_runs` (claim, sweep, dispatch, stats).
    /// `RunStatus` carries payloads, so the list is spelled with the
    /// [`Self::as_db_str`] strings instead of enum values.
    pub const ACTIVE_DB_STR: [&'static str; 3] = ["pending", "running", "waiting_approval"];

    /// Terminal statuses that `FinishRun` may carry.
    #[must_use]
    pub const fn is_terminal(&self) -> bool {
        match self {
            Self::Succeeded | Self::Failed { .. } | Self::Cancelled | Self::TimedOut => true,
            Self::Pending | Self::Running | Self::WaitingApproval { .. } => false,
        }
    }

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
    OutcomeUnknown,
    Cancelled,
}

db_enum!(TaskStatus, kind = "task_status" {
    Blocked => "blocked",
    Ready => "ready",
    Running => "running",
    WaitingApproval => "waiting_approval",
    Succeeded => "succeeded",
    Failed => "failed",
    RetryScheduled => "retry_scheduled",
    OutcomeUnknown => "outcome_unknown",
    Cancelled => "cancelled",
});

impl TaskStatus {
    /// Non-terminal task statuses: the single source for every SQL status
    /// list over `workflow_tasks` (wall-clock deadline enforcement).
    pub const OPEN: [Self; 5] = [
        Self::Blocked,
        Self::Ready,
        Self::Running,
        Self::WaitingApproval,
        Self::RetryScheduled,
    ];
}

/// Whether a task can be safely re-executed if a worker crashes mid-attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum IdempotencyPolicy {
    /// Safe to repeat if a worker crashes (e.g., planning, implementing on a fresh worktree, verifying).
    SafeToRepeat,
    /// External side effect that cannot be blindly repeated (e.g., publishing a PR).
    RequiresReconciliation,
}

db_enum!(IdempotencyPolicy, kind = "idempotency_policy" {
    SafeToRepeat => "safe_to_repeat",
    RequiresReconciliation => "requires_reconciliation",
});

impl IdempotencyPolicy {
    #[must_use]
    pub const fn from_dsl(mode: factory_dsl::IdempotencyMode) -> Self {
        match mode {
            factory_dsl::IdempotencyMode::SafeToRepeat => Self::SafeToRepeat,
            factory_dsl::IdempotencyMode::RequiresReconciliation => Self::RequiresReconciliation,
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
    Cancelled,
}

db_enum!(AttemptStatus, kind = "attempt_status" {
    Running => "running",
    Completed => "completed",
    Failed => "failed",
    LeaseExpired => "lease_expired",
    Cancelled => "cancelled",
});

/// What an attempt executes, for budget accounting: `Agent` attempts alone
/// count toward `RunLimits::max_agent_invocations`. Attempts that fail in
/// pre-flight (`AttemptErrorKind::PrepareFailed`, including credential /
/// grant / skills / MCP / sandbox-launch failures before the harness ran)
/// never started the harness and are excluded from that count by the store.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AttemptKind {
    Agent,
    NonAgent,
}

impl AttemptKind {
    #[must_use]
    pub const fn is_agent(self) -> bool {
        matches!(self, Self::Agent)
    }
}

/// Classification of why a task attempt failed before or during execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AttemptErrorKind {
    BudgetExceeded,
    PrepareFailed,
    HarnessError,
}

db_enum!(AttemptErrorKind, kind = "attempt_error_kind" {
    BudgetExceeded => "BudgetExceeded",
    PrepareFailed => "PrepareFailed",
    HarnessError => "HarnessError",
});

impl From<AttemptErrorKind> for TaskErrorCode {
    fn from(kind: AttemptErrorKind) -> Self {
        match kind {
            AttemptErrorKind::BudgetExceeded => TaskErrorCode::BudgetExceeded,
            AttemptErrorKind::PrepareFailed => TaskErrorCode::PrepareFailed,
            AttemptErrorKind::HarnessError => TaskErrorCode::HarnessError,
        }
    }
}
