/// Maximum single artifact size stored in PostgreSQL BYTEA (10 MiB).
pub const MAX_ARTIFACT_BYTES: usize = 10 * 1024 * 1024;

use crate::ids::CommitSha;
use crate::ids::{ArtifactId, RelativeArtifactPath, RevisionId, RunId, Sha256Hex, TaskId};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Immutable workspace revision (Git ref / commit SHA).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceRevision {
    pub id: RevisionId,
    pub run_id: RunId,
    pub repo_url: String,
    pub base_commit_sha: CommitSha,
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
    pub event_type: RunEventKind,
    pub payload_json: serde_json::Value,
    pub created_at: DateTime<Utc>,
}

/// Kind of a `RunEvent`. Serializes to the exact strings stored in
/// `run_events.event_type` and returned by the API, so adding a variant
/// requires a label everywhere downstream (web matches are exhaustive).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RunEventKind {
    RunCreated,
    RunCompleted,
    RunTimedOut,
    TaskClaimed,
    TaskFailed,
    TaskRetryScheduled,
    TaskRetryPromoted,
    TaskLeaseExpired,
    TaskOutcomeUnknown,
    TaskQuarantined,
    ApprovalRequested,
    ApprovalGranted,
    ApprovalRejected,
    ApprovalTimedOut,
    ArtifactCreated,
    AttemptStarted,
    SpendRecorded,
    StepCompleted,
}

impl RunEventKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RunCreated => "RunCreated",
            Self::RunCompleted => "RunCompleted",
            Self::RunTimedOut => "RunTimedOut",
            Self::TaskClaimed => "TaskClaimed",
            Self::TaskFailed => "TaskFailed",
            Self::TaskRetryScheduled => "TaskRetryScheduled",
            Self::TaskRetryPromoted => "TaskRetryPromoted",
            Self::TaskLeaseExpired => "TaskLeaseExpired",
            Self::TaskOutcomeUnknown => "TaskOutcomeUnknown",
            Self::TaskQuarantined => "TaskQuarantined",
            Self::ApprovalRequested => "ApprovalRequested",
            Self::ApprovalGranted => "ApprovalGranted",
            Self::ApprovalRejected => "ApprovalRejected",
            Self::ApprovalTimedOut => "ApprovalTimedOut",
            Self::ArtifactCreated => "ArtifactCreated",
            Self::AttemptStarted => "AttemptStarted",
            Self::SpendRecorded => "SpendRecorded",
            Self::StepCompleted => "StepCompleted",
        }
    }

    /// Parses a stored `event_type` string. Every variant is produced by
    /// the store, so an unknown value is corrupt data, not a new kind.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "RunCreated" => Some(Self::RunCreated),
            "RunCompleted" => Some(Self::RunCompleted),
            "RunTimedOut" => Some(Self::RunTimedOut),
            "TaskClaimed" => Some(Self::TaskClaimed),
            "TaskFailed" => Some(Self::TaskFailed),
            "TaskRetryScheduled" => Some(Self::TaskRetryScheduled),
            "TaskRetryPromoted" => Some(Self::TaskRetryPromoted),
            "TaskLeaseExpired" => Some(Self::TaskLeaseExpired),
            "TaskOutcomeUnknown" => Some(Self::TaskOutcomeUnknown),
            "TaskQuarantined" => Some(Self::TaskQuarantined),
            "ApprovalRequested" => Some(Self::ApprovalRequested),
            "ApprovalGranted" => Some(Self::ApprovalGranted),
            "ApprovalRejected" => Some(Self::ApprovalRejected),
            "ApprovalTimedOut" => Some(Self::ApprovalTimedOut),
            "ArtifactCreated" => Some(Self::ArtifactCreated),
            "AttemptStarted" => Some(Self::AttemptStarted),
            "SpendRecorded" => Some(Self::SpendRecorded),
            "StepCompleted" => Some(Self::StepCompleted),
            _ => None,
        }
    }

    /// Terminal kinds end a run; every run-ending path emits exactly one.
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::RunCompleted | Self::RunTimedOut)
    }
}
