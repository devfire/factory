use crate::ids::{ApprovalId, ArtifactId, LeaseEpoch, RunId, TaskId, WorkflowId};
use crate::model::CostUsd;
use thiserror::Error;
use uuid::Uuid;

/// Domain validation errors for IDs, paths, and invariants.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum DomainError {
    #[error("identifier `{kind}` is empty")]
    EmptyIdentifier { kind: &'static str },
    #[error("identifier `{kind}` exceeds max length {max}")]
    IdentifierTooLong { kind: &'static str, max: usize },
    #[error("identifier `{kind}` contains invalid character `{ch}`")]
    InvalidIdentifierChar { kind: &'static str, ch: char },
    #[error("invalid SHA-256 hex digest")]
    InvalidSha256,
    #[error("relative artifact path `{path}` escapes root or is not normalized")]
    InvalidArtifactPath { path: String },
    #[error("artifact `{path}` exceeds max size of {max_bytes} bytes")]
    ArtifactTooLarge { path: String, max_bytes: usize },
    #[error("approval binding mismatch: {reason}")]
    ApprovalBindingMismatch { reason: String },
    #[error("invalid workflow definition: {reason}")]
    InvalidWorkflow { reason: String },
    #[error("invalid run limits: {reason}")]
    InvalidRunLimits { reason: String },
    #[error("invalid cost value: {reason}")]
    InvalidCost { reason: String },
}

/// Error returned when parsing a database string representation of a domain enum fails.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[error("unknown {kind} `{value}`")]
pub struct ParseEnumError {
    pub kind: &'static str,
    pub value: String,
}

/// Persistence and coordination errors returned by `RunStore` and `ArtifactStore`.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum StoreError {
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
    #[error("domain validation failed: {0}")]
    Domain(#[from] DomainError),
    #[error("storage row decode failed for {entity}: {message}")]
    Decode {
        entity: &'static str,
        message: String,
        #[source]
        source: Option<Box<dyn std::error::Error + Send + Sync>>,
    },
    #[error("storage backend error: {message}")]
    Backend {
        message: String,
        #[source]
        source: Option<Box<dyn std::error::Error + Send + Sync>>,
    },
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
/// Every variant carries the proxy-observed spend (`cost_usd`), so a
/// failed attempt still debits the run no matter which path failed
/// (retries must not be free). `None` means no proxy spend was observed
/// (e.g. the failure predates any token grant).
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum HarnessError {
    #[error("harness launch failed: {message}")]
    LaunchFailed {
        message: String,
        retryable: bool,
        cost_usd: Option<CostUsd>,
    },
    #[error("harness execution timed out")]
    Timeout {
        /// Proxy-observed spend before the deadline, so failed attempts
        /// still debit the run (retries must not be free).
        cost_usd: Option<CostUsd>,
    },
    #[error("harness execution cancelled")]
    Cancelled {
        /// Proxy-observed spend before cancellation (see `Timeout`).
        cost_usd: Option<CostUsd>,
    },
    #[error("workspace preparation failed: {message}")]
    WorkspaceFailed {
        message: String,
        retryable: bool,
        cost_usd: Option<CostUsd>,
    },
    #[error("output artifact collection failed: {source}")]
    ArtifactCollection {
        source: DomainError,
        cost_usd: Option<CostUsd>,
    },
    #[error("harness output exceeded {max_bytes} bytes")]
    OutputTooLarge {
        max_bytes: usize,
        cost_usd: Option<CostUsd>,
    },
}

impl From<DomainError> for HarnessError {
    fn from(source: DomainError) -> Self {
        Self::ArtifactCollection {
            source,
            cost_usd: None,
        }
    }
}

impl HarnessError {
    #[must_use]
    pub fn is_retryable(&self) -> bool {
        match self {
            Self::LaunchFailed { retryable, .. } | Self::WorkspaceFailed { retryable, .. } => {
                *retryable
            }
            Self::Timeout { .. } => true,
            Self::Cancelled { .. }
            | Self::ArtifactCollection { .. }
            | Self::OutputTooLarge { .. } => false,
        }
    }

    /// Proxy-observed spend carried on every failure, so the worker can
    /// still debit the attempt/run (failed attempts are not free).
    #[must_use]
    pub fn observed_cost_usd(&self) -> Option<CostUsd> {
        match self {
            Self::LaunchFailed { cost_usd, .. }
            | Self::Timeout { cost_usd }
            | Self::Cancelled { cost_usd }
            | Self::WorkspaceFailed { cost_usd, .. }
            | Self::ArtifactCollection { cost_usd, .. }
            | Self::OutputTooLarge { cost_usd, .. } => *cost_usd,
        }
    }

    /// Attaches proxy-observed spend to a failure that was built without
    /// it (e.g. by a helper that never saw the token grant), overwriting
    /// any value already present. The harness calls this once the grant
    /// is revoked and its final snapshot is known.
    #[must_use]
    pub fn with_observed_cost(self, cost_usd: Option<CostUsd>) -> Self {
        match self {
            Self::LaunchFailed {
                message, retryable, ..
            } => Self::LaunchFailed {
                message,
                retryable,
                cost_usd,
            },
            Self::Timeout { .. } => Self::Timeout { cost_usd },
            Self::Cancelled { .. } => Self::Cancelled { cost_usd },
            Self::WorkspaceFailed {
                message, retryable, ..
            } => Self::WorkspaceFailed {
                message,
                retryable,
                cost_usd,
            },
            Self::ArtifactCollection { source, .. } => {
                Self::ArtifactCollection { source, cost_usd }
            }
            Self::OutputTooLarge { max_bytes, .. } => Self::OutputTooLarge {
                max_bytes,
                cost_usd,
            },
        }
    }
}
