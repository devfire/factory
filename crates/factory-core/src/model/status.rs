use crate::error::ParseEnumError;
use crate::ids::ApprovalId;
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
    Cancelled,
}

impl AttemptStatus {
    #[must_use]
    pub const fn as_db_str(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::LeaseExpired => "lease_expired",
            Self::Cancelled => "cancelled",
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
            "cancelled" => Ok(Self::Cancelled),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attempt_enums_roundtrip_db_strings() {
        for s in [
            AttemptStatus::Running,
            AttemptStatus::Completed,
            AttemptStatus::Failed,
            AttemptStatus::LeaseExpired,
            AttemptStatus::Cancelled,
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
