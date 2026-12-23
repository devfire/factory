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
    pub event_type: String,
    pub payload_json: serde_json::Value,
    pub created_at: DateTime<Utc>,
}
