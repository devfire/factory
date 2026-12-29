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

pub use crate::store_error::{
    IdentityStoreError, IntakeStoreError, LlmProviderStoreError, McpStoreError,
    RepositoryStoreError, RunStoreError, SharedStoreError, SkillStoreError, StoreError,
};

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

        let area_backend = McpStoreError::Backend {
            message: "down".to_owned(),
            source: None,
        };
        assert!(area_backend.as_harness_error("mcp").is_retryable());
        let area_definite = McpStoreError::McpServerNotConnected(Uuid::nil());
        assert!(!area_definite.as_harness_error("mcp").is_retryable());
    }
}
