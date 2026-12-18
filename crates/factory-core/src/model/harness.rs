use crate::forge::ChangeRequestInput;
use crate::ids::{ExternalExecutionId, RelativeArtifactPath, RunId, TaskId};
use serde::{Deserialize, Serialize};
use std::time::Duration;

use super::{CostUsd, NetworkAccess, WorkspaceMode};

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
    /// If set, open/reuse a forge change request (PR/MR) host-side after
    /// the publish push. The head branch is derived from
    /// `publish_revision_ref` (`refs/heads/factory/<run>`).
    pub change_request: Option<ChangeRequestInput>,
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
    /// Forge-neutral change-request URL created/reused host-side, if any.
    pub change_request_url: Option<String>,
}
