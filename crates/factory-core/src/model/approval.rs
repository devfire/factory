use crate::ids::CommitSha;
use crate::ids::{ApprovalId, ArtifactId, RunId, Sha256Hex, TaskId};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Cryptographic binding of an approval to exact plan + repo + workflow inputs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalBinding {
    pub plan_artifact_id: ArtifactId,
    pub plan_sha256: Sha256Hex,
    pub base_commit_sha: CommitSha,
    pub workflow_sha256: Sha256Hex,
}

/// Status of a human-in-the-loop approval gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ApprovalStatus {
    Pending,
    Approved,
    Rejected,
    TimedOut,
    Cancelled,
}

db_enum!(ApprovalStatus, kind = "approval_status" {
    Pending => "pending",
    Approved => "approved",
    Rejected => "rejected",
    TimedOut => "timed_out",
    Cancelled => "cancelled",
});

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
