use crate::forge::{ChangeRequestInput, RepositoryGrant};
use crate::ids::CommitSha;
use crate::ids::{ExternalExecutionId, RelativeArtifactPath, RunId, TaskId};
use crate::intake::RunWorkOrigin;
use crate::llm_enrollment::{CredentialMaterial, LlmProviderKind};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::time::Duration;

use super::{CostUsd, MAX_ARTIFACT_BYTES, NetworkAccess, WorkspaceMode};
pub use factory_dsl::OutputByteLimit;

// Compile-time guard: the DSL output ceiling must never exceed what the
// artifact store can persist (captured stdout is stored as an artifact).
const _: () = assert!(factory_dsl::FACTORY_MAX_OUTPUT_BYTES <= MAX_ARTIFACT_BYTES as u64);

/// What a harness invocation should execute inside the sandbox.
#[derive(Debug, Clone)]
pub enum HarnessCommand {
    /// Run `omp` in headless YOLO mode (`omp -p --approval-mode=yolo --mode=json --no-pty ...`).
    OmpYolo {
        prompt: String,
        /// Required model selector; workflows that omit it never parse.
        model: String,
        /// Pinned tenant LLM-provider connection (`<kind>-<12 hex>` provider
        /// ref) this task may bill, when the workflow revision named one.
        /// Resolution fails closed if the workflow's current binding for
        /// that kind is a different connection.
        llm_provider_ref: Option<String>,
        /// Remote MCP servers opted into by this step (default empty).
        mcp_servers: Vec<factory_dsl::McpServerRef>,
        /// Optional skill-name allowlist from the workflow DSL (`None` = all
        /// snapshotted tenant skills, `Some([])` = none, `Some([...])` =
        /// explicit allowlist resolved at task start).
        skills: Option<Vec<String>>,
        max_cost_usd: CostUsd,
        max_time: Duration,
        output_schema: Option<String>,
        /// Effective cap (bytes) on captured harness stdout and stderr, per stream.
        max_output_bytes: OutputByteLimit,
    },
    /// Run a direct command array (e.g., `["python3", "-m", "unittest"]`)
    /// with optional deterministic environment variables.
    Command {
        argv: Vec<String>,
        env: BTreeMap<String, String>,
        /// Effective cap (bytes) on captured harness stdout and stderr, per stream.
        max_output_bytes: OutputByteLimit,
    },
    /// Host-only git publish step (checkout + push `publish_revision_ref` +
    /// optional forge change request). Runs entirely on the host using the
    /// isolated git dir and brokered credentials without spawning a sandbox.
    GitPublish,
}

/// Input specification passed to `HarnessRunner::execute`.
#[derive(Debug, Clone)]
pub struct HarnessRequest {
    pub run_id: RunId,
    pub task_id: TaskId,
    /// Owner of the run; scopes anything the worker caches between tasks.
    pub tenant_id: uuid::Uuid,
    pub external_id: ExternalExecutionId,
    pub repo_url: String,
    /// Set for runs on a registered repository: the only source of forge
    /// credentials.
    pub repository: Option<RepositoryGrant>,
    /// Login of the user who started the run, for commit attribution.
    pub requested_by: String,
    /// Originating work item metadata, if the run came from the intake backlog.
    pub work_origin: Option<RunWorkOrigin>,
    /// Run's base commit SHA; used to detect whether the workspace has commits
    /// ahead of the base when publishing a change request.
    pub base_commit: CommitSha,
    /// Commit the workspace is checked out at.
    pub input_commit: CommitSha,
    /// Ref to fetch so `input_commit` is present; never checked out itself.
    pub input_ref: Option<String>,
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
    /// Tenant LLM credentials resolved at task start (issue #52 Phase 2):
    /// decrypted host-side only, handed to the harness for grant minting,
    /// never serialized into the sandbox. Empty for non-LLM commands and
    /// when no connection is bound (the harness then fails closed unless
    /// deployment-global env credentials were explicitly trusted).
    pub llm_credentials: Vec<LlmCredentialOffer>,
    /// Per-task MCP grant offers resolved at task start (empty by default).
    pub mcp_servers: Vec<crate::mcp::McpServerGrantOffer>,
    /// Materialized tenant skills resolved from the run's creation-time
    /// snapshot, mounted read-only under `/home/sandbox/.omp/agent/skills/`.
    pub skills: Vec<crate::skill::MaterializedSkill>,
}

/// One tenant credential resolved for a single task grant. The secret is
/// zeroized with the offer and joins only that task's redaction set.
#[derive(Clone)]
pub struct LlmCredentialOffer {
    pub connection_id: uuid::Uuid,
    pub kind: LlmProviderKind,
    pub material: CredentialMaterial,
}

impl std::fmt::Debug for LlmCredentialOffer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LlmCredentialOffer")
            .field("connection_id", &self.connection_id)
            .field("kind", &self.kind)
            .field("material", &self.material)
            .finish()
    }
}

/// A ref pushed by a task and the commit it pointed at when pushed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublishedRevision {
    pub revision_ref: String,
    pub commit: CommitSha,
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
    pub published_revision: Option<PublishedRevision>,
    /// Forge-neutral change-request URL created/reused host-side, if any.
    pub change_request_url: Option<String>,
    /// Proxy-known cost attributed per tenant LLM connection
    /// (issue #52 Phase 2): debited to each connection's
    /// `spent_micros_usd` alongside the run-cost debit at finalization.
    /// Env-global providers have no connection and never appear here.
    #[serde(default)]
    pub llm_provider_costs: Vec<(uuid::Uuid, CostUsd)>,
    /// The pinned connection when the grant served exactly one tenant
    /// provider; recorded on the task attempt as the spend ledger pin.
    #[serde(default)]
    pub llm_provider_id: Option<uuid::Uuid>,
}
