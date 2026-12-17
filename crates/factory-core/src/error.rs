use crate::ids::{ApprovalId, ArtifactId, LeaseEpoch, RunId, TaskId};
use thiserror::Error;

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
    #[error("stale lease for task {task_id}: expected epoch {expected}")]
    StaleLease { task_id: TaskId, expected: LeaseEpoch },
    #[error("idempotency conflict for scope `{scope}` key `{key}`: payload fingerprint mismatch")]
    IdempotencyConflict { scope: String, key: String },
    #[error("idempotency request still in progress for scope `{scope}` key `{key}`")]
    IdempotencyInProgress { scope: String, key: String },
    #[error("invalid state transition: {reason}")]
    InvalidTransition { reason: String },
    #[error("run budget exceeded: {reason}")]
    BudgetExceeded { reason: String },
    #[error("domain validation failed: {0}")]
    Domain(#[from] DomainError),
    #[error("storage backend error: {message}")]
    Backend {
        message: String,
        #[source]
        source: Option<Box<dyn std::error::Error + Send + Sync>>,
    },
}

/// Harness execution errors classified into retryable vs terminal.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum HarnessError {
    #[error("harness launch failed: {message}")]
    LaunchFailed { message: String, retryable: bool },
    #[error("harness execution timed out")]
    Timeout,
    #[error("harness execution cancelled")]
    Cancelled,
    #[error("workspace preparation failed: {message}")]
    WorkspaceFailed { message: String, retryable: bool },
    #[error("output artifact collection failed: {0}")]
    ArtifactCollection(#[from] DomainError),
    #[error("harness output exceeded {max_bytes} bytes")]
    OutputTooLarge { max_bytes: usize },
}

impl HarnessError {
    #[must_use]
    pub fn is_retryable(&self) -> bool {
        match self {
            Self::LaunchFailed { retryable, .. } | Self::WorkspaceFailed { retryable, .. } => {
                *retryable
            }
            Self::Timeout => true,
            Self::Cancelled | Self::ArtifactCollection(_) | Self::OutputTooLarge { .. } => false,
        }
    }
}
