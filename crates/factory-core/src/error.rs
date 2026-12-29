use crate::ids::SkillId;
use crate::ids::{ApprovalId, ArtifactId, LeaseEpoch, RunId, ScheduleId, TaskId, WorkflowId};
use crate::ids::{ForgeConnectionId, IntakeRuleId, RepositoryId, WorkItemId};
use crate::model::CostUsd;
use thiserror::Error;
use uuid::Uuid;

/// Domain validation errors for IDs, paths, and invariants.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum DomainError {
    #[error("identifier `{kind}` is empty")]
    EmptyIdentifier { kind: &'static str },
    #[error("identifier `{kind}` exceeds max length {max}")]
    IdentifierTooLong { kind: &'static str, max: usize },
    #[error("identifier `{kind}` contains invalid character `{ch}`")]
    InvalidIdentifierChar { kind: &'static str, ch: char },
    #[error("invalid SHA-256 hex digest")]
    InvalidSha256,
    #[error("invalid commit ID: expected a full 40/64-char hex SHA")]
    InvalidCommitSha,
    #[error("relative artifact path `{path}` escapes root or is not normalized")]
    InvalidArtifactPath { path: String },
    #[error("artifact `{path}` exceeds max size of {max_bytes} bytes")]
    ArtifactTooLarge { path: String, max_bytes: usize },
    #[error("output artifact `{path}` was not written by the step")]
    ArtifactMissing { path: String },
    #[error("artifact `{path}` could not be read or written: {reason}")]
    ArtifactIo { path: String, reason: String },
    #[error("approval binding mismatch: {reason}")]
    ApprovalBindingMismatch { reason: String },
    #[error("invalid workflow definition: {reason}")]
    InvalidWorkflow { reason: String },
    #[error("invalid run limits: {reason}")]
    InvalidRunLimits { reason: String },
    #[error("invalid cost value: {reason}")]
    InvalidCost { reason: String },
    #[error("too many LLM provider ids: {count} exceeds max {max}")]
    TooManyLlmProviders { count: usize, max: usize },
}

/// Error returned when parsing a database string representation of a domain enum fails.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[error("unknown {kind} `{value}`")]
pub struct ParseEnumError {
    pub kind: &'static str,
    pub value: String,
}

/// Persistence and coordination errors returned by the run ports and `ArtifactStore`.
#[derive(Debug, Error)]
pub enum StoreError {
    #[error("tenant `{0}` not found")]
    TenantNotFound(String),
    /// A member or account named in an administration request.
    #[error("{0} not found")]
    IdentityNotFound(&'static str),
    #[error("{reason}")]
    IdentityConflict { reason: String },
    #[error("repository {0} not found")]
    RepositoryNotFound(RepositoryId),
    #[error("forge connection {0} not found")]
    ForgeConnectionNotFound(ForgeConnectionId),
    #[error("{reason}")]
    RepositoryConflict { reason: String },
    #[error("{reason}")]
    InvalidRepositoryRequest { reason: String },
    #[error("work item {0} not found")]
    WorkItemNotFound(WorkItemId),
    #[error("work item conflict: {reason}")]
    WorkItemConflict { reason: String },
    #[error("intake rule {0} not found")]
    IntakeRuleNotFound(IntakeRuleId),
    #[error("intake rule conflict: {reason}")]
    IntakeRuleConflict { reason: String },
    #[error("schedule {0} not found")]
    ScheduleNotFound(ScheduleId),
    #[error("schedule conflict: {reason}")]
    ScheduleConflict { reason: String },
    #[error("{reason}")]
    InvalidIntakeRequest { reason: String },
    #[error("workflow run {0} not found")]
    RunNotFound(RunId),
    #[error("workflow task {0} not found")]
    TaskNotFound(TaskId),
    #[error("approval request {0} not found")]
    ApprovalNotFound(ApprovalId),
    #[error("artifact {0} not found")]
    ArtifactNotFound(ArtifactId),
    #[error("workflow {0} not found")]
    WorkflowNotFound(WorkflowId),
    #[error("workflow {workflow_id} revision {revision} not found")]
    WorkflowRevisionNotFound {
        workflow_id: WorkflowId,
        revision: u32,
    },
    #[error("workflow name `{name}` already exists")]
    WorkflowNameConflict { name: String },
    #[error("workflow {workflow_id} revision conflict: expected {expected}, actual {actual}")]
    WorkflowRevisionConflict {
        workflow_id: WorkflowId,
        expected: u32,
        actual: u32,
    },
    #[error("workflow {0} is archived")]
    WorkflowArchived(WorkflowId),
    #[error("workflow {workflow_id} name is immutable: expected `{expected}`, got `{actual}`")]
    WorkflowNameMismatch {
        workflow_id: WorkflowId,
        expected: String,
        actual: String,
    },
    #[error("stale lease for task {task_id}: expected epoch {expected}")]
    StaleLease {
        task_id: TaskId,
        expected: LeaseEpoch,
    },
    #[error("idempotency conflict for scope `{scope}` key `{key}`: payload fingerprint mismatch")]
    IdempotencyConflict { scope: String, key: String },
    #[error("idempotency request still in progress for scope `{scope}` key `{key}`")]
    IdempotencyInProgress { scope: String, key: String },
    #[error("invalid state transition: {reason}")]
    InvalidTransition { reason: String },
    #[error("forbidden: {reason}")]
    Forbidden { reason: String },
    #[error("run budget exceeded: {reason}")]
    BudgetExceeded { reason: String },
    #[error("LLM provider connection {0} not found")]
    LlmProviderNotFound(Uuid),
    #[error("LLM provider conflict: {reason}")]
    LlmProviderConflict { reason: String },
    #[error("skill {0} not found")]
    SkillNotFound(SkillId),
    #[error("skill name `{name}` already exists")]
    SkillNameConflict { name: String },
    #[error("invalid skill: {reason}")]
    InvalidSkill { reason: String },
    #[error("MCP server {0} not found")]
    McpServerNotFound(Uuid),
    #[error("MCP server name `{name}` already exists")]
    McpServerNameConflict { name: String },
    #[error("invalid MCP server: {reason}")]
    InvalidMcpServer { reason: String },
    #[error("MCP server {0} is not connected")]
    McpServerNotConnected(Uuid),
    #[error("MCP server {0} was reconfigured while its login was in progress")]
    McpServerConfigChanged(Uuid),
    #[error("MCP server {0} is not bound to this workflow")]
    McpServerNotBound(Uuid),
    #[error("MCP tool `{tool}` is outside the workflow binding ceiling")]
    McpToolOutsideBindingCeiling { tool: String },
    #[error("domain validation failed: {0}")]
    Domain(#[from] DomainError),
    #[error("storage row decode failed for {entity}: {message}")]
    Decode {
        entity: &'static str,
        message: String,
        #[source]
        source: Option<Box<dyn std::error::Error + Send + Sync>>,
    },
    /// The database rejected the values themselves (SQLSTATE class 22), so
    /// retrying the same write can never succeed.
    #[error("storage rejected invalid data: {message}")]
    InvalidData { message: String },
    #[error("storage backend error: {message}")]
    Backend {
        message: String,
        #[source]
        source: Option<Box<dyn std::error::Error + Send + Sync>>,
    },
}

impl StoreError {
    /// Whether repeating the same operation later may succeed. Every other
    /// variant is a definite answer or undecodable data, which a retry would
    /// only meet again.
    #[must_use]
    pub const fn is_transient(&self) -> bool {
        match self {
            Self::Backend { .. } => true,
            Self::RunNotFound(_)
            | Self::TaskNotFound(_)
            | Self::ApprovalNotFound(_)
            | Self::ArtifactNotFound(_)
            | Self::WorkflowNotFound(_)
            | Self::WorkflowRevisionNotFound { .. }
            | Self::WorkflowNameConflict { .. }
            | Self::WorkflowRevisionConflict { .. }
            | Self::WorkflowArchived(_)
            | Self::WorkflowNameMismatch { .. }
            | Self::StaleLease { .. }
            | Self::IdempotencyConflict { .. }
            | Self::IdempotencyInProgress { .. }
            | Self::InvalidTransition { .. }
            | Self::InvalidData { .. }
            | Self::BudgetExceeded { .. }
            | Self::Domain(_)
            | Self::Forbidden { .. }
            | Self::LlmProviderNotFound(_)
            | Self::LlmProviderConflict { .. }
            | Self::SkillNotFound(_)
            | Self::SkillNameConflict { .. }
            | Self::InvalidSkill { .. }
            | Self::McpServerNotFound(_)
            | Self::McpServerNameConflict { .. }
            | Self::InvalidMcpServer { .. }
            | Self::McpServerNotConnected(_)
            | Self::McpServerConfigChanged(_)
            | Self::McpServerNotBound(_)
            | Self::McpToolOutsideBindingCeiling { .. }
            | Self::TenantNotFound(_)
            | Self::IdentityNotFound(_)
            | Self::IdentityConflict { .. }
            | Self::RepositoryNotFound(_)
            | Self::ForgeConnectionNotFound(_)
            | Self::RepositoryConflict { .. }
            | Self::InvalidRepositoryRequest { .. }
            | Self::WorkItemNotFound(_)
            | Self::WorkItemConflict { .. }
            | Self::IntakeRuleNotFound(_)
            | Self::IntakeRuleConflict { .. }
            | Self::InvalidIntakeRequest { .. }
            | Self::ScheduleNotFound(_)
            | Self::ScheduleConflict { .. }
            | Self::Decode { .. } => false,
        }
    }
}

impl From<ParseEnumError> for StoreError {
    fn from(err: ParseEnumError) -> Self {
        Self::Decode {
            entity: err.kind,
            message: err.to_string(),
            source: Some(Box::new(err)),
        }
    }
}

/// Harness execution errors classified into retryable vs terminal.
///
/// Carries the proxy-observed spend (`cost_usd`) alongside `kind`, so a
/// failed attempt still debits the run no matter which path failed
/// (retries must not be free). `None` means no proxy spend was observed
/// (e.g. the failure predates any token grant).
#[derive(Debug, Error)]
#[error("{kind}")]
pub struct HarnessError {
    #[source]
    pub kind: HarnessErrorKind,
    /// Whether the harness may already have produced an outside effect
    /// (e.g. a push). Set by the publish path once publication starts;
    /// `false` means the failure predates any side effect and the task
    /// is safe to repeat regardless of its idempotency policy (#296).
    pub side_effect_started: bool,
    pub cost_usd: Option<CostUsd>,
    /// Per-connection known spend observed before the failure (issue #83):
    /// timeout/cancel paths carry the same breakdown as a completed
    /// outcome's `llm_provider_costs`, so retries/catches/failures debit
    /// `llm_providers.spent_micros_usd`. Empty when no proxy spend was
    /// observed or all spend was env-global (no connection to debit).
    pub llm_debits: Vec<(Uuid, CostUsd)>,
    /// Captured process output for failures that happen after the
    /// sandbox ran (e.g. a resource-limit breach, #334.2), so the
    /// worker can store it as failure evidence/log instead of
    /// discarding it. `None` when no output was captured. Boxed so
    /// `HarnessError` stays small enough for `Result` returns.
    pub output: Option<Box<CapturedOutput>>,
}

/// Process output captured before a harness failure (#334.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapturedOutput {
    pub stdout: String,
    pub stderr: String,
    pub exit_code: Option<i32>,
}

/// Classification of harness execution failures.
#[derive(Debug, Error)]
pub enum HarnessErrorKind {
    #[error("harness launch failed: {message}")]
    LaunchFailed { message: String, retryable: bool },
    #[error("harness execution timed out")]
    Timeout,
    #[error("harness execution cancelled")]
    Cancelled,
    #[error("workspace preparation failed: {message}")]
    WorkspaceFailed { message: String, retryable: bool },
    #[error("output artifact collection failed: {source}")]
    ArtifactCollection { source: DomainError },
    #[error("harness output exceeded {max_bytes} bytes")]
    OutputTooLarge { max_bytes: usize },
    #[error("sandbox exceeded its {resource} limit")]
    ResourceLimitExceeded { resource: &'static str },
}

impl From<HarnessErrorKind> for HarnessError {
    fn from(kind: HarnessErrorKind) -> Self {
        Self {
            kind,
            side_effect_started: false,
            cost_usd: None,
            llm_debits: Vec::new(),
            output: None,
        }
    }
}

impl From<DomainError> for HarnessError {
    fn from(source: DomainError) -> Self {
        Self::from(HarnessErrorKind::ArtifactCollection { source })
    }
}

impl StoreError {
    /// Classifies this error as a harness launch failure: transient store
    /// errors are retryable, definite answers fail closed.
    #[must_use]
    pub fn as_harness_error(&self, context: &str) -> HarnessError {
        HarnessError::launch_failed(format!("{context}: {self}"), self.is_transient())
    }
}

impl HarnessError {
    /// A launch/pre-flight failure; `retryable` schedules a retry of the
    /// same task rather than failing it.
    #[must_use]
    pub fn launch_failed(message: String, retryable: bool) -> Self {
        Self::new(HarnessErrorKind::LaunchFailed { message, retryable })
    }

    #[must_use]
    pub fn new(kind: HarnessErrorKind) -> Self {
        Self {
            kind,
            side_effect_started: false,
            cost_usd: None,
            llm_debits: Vec::new(),
            output: None,
        }
    }

    /// Attaches the captured process output, so a failure after the
    /// sandbox ran (e.g. `ResourceLimitExceeded`) does not discard
    /// the step's stdout/stderr/exit code.
    #[must_use]
    pub fn with_captured_output(
        mut self,
        stdout: String,
        stderr: String,
        exit_code: Option<i32>,
    ) -> Self {
        self.output = Some(Box::new(CapturedOutput {
            stdout,
            stderr,
            exit_code,
        }));
        self
    }

    /// Marks that an outside effect may already have happened, so a
    /// `RequiresReconciliation` task must not be retried (#296). Chain
    /// on the error returned by the effectful operation.
    #[must_use]
    pub fn with_side_effect_started(mut self) -> Self {
        self.side_effect_started = true;
        self
    }

    #[must_use]
    pub fn is_retryable(&self) -> bool {
        match &self.kind {
            HarnessErrorKind::LaunchFailed { retryable, .. }
            | HarnessErrorKind::WorkspaceFailed { retryable, .. } => *retryable,
            // A step that simply did not write its declared output is
            // retryable-by-nature; route_task_failure still gates the
            // retry on the task being SafeToRepeat.
            HarnessErrorKind::Timeout
            | HarnessErrorKind::ArtifactCollection {
                source: DomainError::ArtifactMissing { .. },
            } => true,
            HarnessErrorKind::Cancelled
            | HarnessErrorKind::ArtifactCollection { .. }
            | HarnessErrorKind::OutputTooLarge { .. }
            | HarnessErrorKind::ResourceLimitExceeded { .. } => false,
        }
    }

    /// Proxy-observed spend carried on every failure, so the worker can
    /// still debit the attempt/run (failed attempts are not free).
    #[must_use]
    pub const fn observed_cost_usd(&self) -> Option<CostUsd> {
        self.cost_usd
    }

    /// Attaches proxy-observed spend to a failure that was built without
    /// it (e.g. by a helper that never saw the token grant), overwriting
    /// any value already present. The harness calls this once the grant
    /// is revoked and its final snapshot is known.
    #[must_use]
    pub const fn with_observed_cost(mut self, cost_usd: Option<CostUsd>) -> Self {
        self.cost_usd = cost_usd;
        self
    }

    /// Per-connection spend observed before the failure, carried into
    /// every run-level debit (retry/catch/fail) so a failed attempt's
    /// spend advances each connection's ceiling ledger.
    #[must_use]
    pub fn observed_llm_debits(&self) -> &[(Uuid, CostUsd)] {
        &self.llm_debits
    }

    /// Attaches per-connection spend to a failure, overwriting any value
    /// already present. The harness calls this once the grant is revoked
    /// and its final snapshot is known.
    #[must_use]
    pub fn with_llm_debits(mut self, llm_debits: Vec<(Uuid, CostUsd)>) -> Self {
        self.llm_debits = llm_debits;
        self
    }

    /// Attaches both aggregate and per-connection observed spend.
    #[must_use]
    pub fn with_observed_spend(
        self,
        cost_usd: Option<CostUsd>,
        llm_debits: Vec<(Uuid, CostUsd)>,
    ) -> Self {
        self.with_observed_cost(cost_usd)
            .with_llm_debits(llm_debits)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn store_error_classifies_transient_as_retryable() {
        let backend = StoreError::Backend {
            message: "down".to_owned(),
            source: None,
        };
        assert!(backend.as_harness_error("load").is_retryable());
        let definite = StoreError::BudgetExceeded {
            reason: "cap".to_owned(),
        };
        assert!(!definite.as_harness_error("load").is_retryable());
    }
}
