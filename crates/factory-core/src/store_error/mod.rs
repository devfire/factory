//! Store errors split by area (#338): ports return their narrow area error,
//! [`SharedStoreError`] carries cross-cutting backend/decode/validation
//! failures, and [`StoreError`] remains the union for composing services.

mod conversions;

pub use self::conversions::StoreError;

use crate::error::{DomainError, HarnessError, ParseEnumError};
use crate::ids::{
    ApprovalId, ArtifactId, ForgeConnectionId, IntakeRuleId, LeaseEpoch, RepositoryId, RunId,
    ScheduleId, SkillId, TaskId, WorkItemId, WorkflowId,
};
use thiserror::Error;
use uuid::Uuid;

macro_rules! shared_store_error {
    ($name:ident, { $($variant:tt)* }) => {
        #[derive(Debug, Error)]
        pub enum $name {
            #[error("domain validation failed: {0}")]
            Domain(#[from] DomainError),
            #[error("storage row decode failed for {entity}: {message}")]
            Decode {
                entity: &'static str,
                message: String,
                #[source]
                source: Option<Box<dyn std::error::Error + Send + Sync>>,
            },
            #[error("storage rejected invalid data: {message}")]
            InvalidData { message: String },
            #[error("storage backend error: {message}")]
            Backend {
                message: String,
                #[source]
                source: Option<Box<dyn std::error::Error + Send + Sync>>,
            },
            #[error("forbidden: {reason}")]
            Forbidden { reason: String },
            #[error("invalid state transition: {reason}")]
            InvalidTransition { reason: String },
            $($variant)*
        }

        impl $name {
            #[must_use]
            pub const fn is_transient(&self) -> bool {
                matches!(self, Self::Backend { .. })
            }

            /// Classifies this error as a harness launch failure: transient
            /// store errors are retryable, definite answers fail closed.
            #[must_use]
            pub fn as_harness_error(&self, context: &str) -> HarnessError {
                HarnessError::launch_failed(format!("{context}: {self}"), self.is_transient())
            }
        }

        impl From<ParseEnumError> for $name {
            fn from(err: ParseEnumError) -> Self {
                Self::Decode {
                    entity: err.kind,
                    message: err.to_string(),
                    source: Some(Box::new(err)),
                }
            }
        }
    };
}

shared_store_error!(SharedStoreError, {});

macro_rules! area_error {
    ($name:ident, { $($variant:tt)* }) => {
        shared_store_error!($name, { $($variant)* });

        impl From<SharedStoreError> for $name {
            fn from(err: SharedStoreError) -> Self {
                match err {
                    SharedStoreError::Domain(inner) => Self::Domain(inner),
                    SharedStoreError::Decode { entity, message, source } => {
                        Self::Decode { entity, message, source }
                    }
                    SharedStoreError::InvalidData { message } => Self::InvalidData { message },
                    SharedStoreError::Backend { message, source } => {
                        Self::Backend { message, source }
                    }
                    SharedStoreError::Forbidden { reason } => Self::Forbidden { reason },
                    SharedStoreError::InvalidTransition { reason } => {
                        Self::InvalidTransition { reason }
                    }
                }
            }
        }
    };
}

area_error!(
    IdentityStoreError,
    {
        #[error("tenant `{0}` not found")]
        TenantNotFound(String),
        #[error("{0} not found")]
        IdentityNotFound(&'static str),
        #[error("{reason}")]
        IdentityConflict { reason: String },
    }
);

area_error!(
    RepositoryStoreError,
    {
        #[error("repository {0} not found")]
        RepositoryNotFound(RepositoryId),
        #[error("forge connection {0} not found")]
        ForgeConnectionNotFound(ForgeConnectionId),
        #[error("{reason}")]
        RepositoryConflict { reason: String },
        #[error("{reason}")]
        InvalidRepositoryRequest { reason: String },
    }
);

area_error!(
    IntakeStoreError,
    {
        #[error("work item {0} not found")]
        WorkItemNotFound(WorkItemId),
        #[error("work item conflict: {reason}")]
        WorkItemConflict { reason: String },
        #[error("intake rule {0} not found")]
        IntakeRuleNotFound(IntakeRuleId),
        #[error("intake rule conflict: {reason}")]
        IntakeRuleConflict { reason: String },
        #[error("{reason}")]
        InvalidIntakeRequest { reason: String },
        #[error("schedule {0} not found")]
        ScheduleNotFound(ScheduleId),
        #[error("schedule conflict: {reason}")]
        ScheduleConflict { reason: String },
        #[error("repository {0} not found")]
        RepositoryNotFound(RepositoryId),
        #[error("workflow {0} not found")]
        WorkflowNotFound(WorkflowId),
        #[error("workflow {0} is archived")]
        WorkflowArchived(WorkflowId),
    }
);

area_error!(
    RunStoreError,
    {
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
        WorkflowRevisionNotFound { workflow_id: WorkflowId, revision: u32 },
        #[error("workflow name `{name}` already exists")]
        WorkflowNameConflict { name: String },
        #[error("workflow {workflow_id} revision conflict: expected {expected}, actual {actual}")]
        WorkflowRevisionConflict { workflow_id: WorkflowId, expected: u32, actual: u32 },
        #[error("workflow {0} is archived")]
        WorkflowArchived(WorkflowId),
        #[error("workflow {workflow_id} name is immutable: expected `{expected}`, got `{actual}`")]
        WorkflowNameMismatch { workflow_id: WorkflowId, expected: String, actual: String },
        #[error("idempotency conflict for scope `{scope}` key `{key}`: payload fingerprint mismatch")]
        IdempotencyConflict { scope: String, key: String },
        #[error("idempotency request still in progress for scope `{scope}` key `{key}`")]
        IdempotencyInProgress { scope: String, key: String },
        #[error("run budget exceeded: {reason}")]
        BudgetExceeded { reason: String },
        #[error("stale lease for task {task_id}: expected epoch {expected}")]
        StaleLease {
            task_id: TaskId,
            expected: LeaseEpoch,
        },
        #[error("repository {0} not found")]
        RepositoryNotFound(RepositoryId),
        #[error("{reason}")]
        InvalidRepositoryRequest { reason: String },
        #[error("LLM provider connection {0} not found")]
        LlmProviderNotFound(Uuid),
        #[error("LLM provider conflict: {reason}")]
        LlmProviderConflict { reason: String },
        #[error("MCP server {0} not found")]
        McpServerNotFound(Uuid),
        #[error("invalid MCP server: {reason}")]
        InvalidMcpServer { reason: String },
        #[error("MCP server {0} is not connected")]
        McpServerNotConnected(Uuid),
        #[error("MCP tool `{tool}` is outside the workflow binding ceiling")]
        McpToolOutsideBindingCeiling { tool: String },
        #[error("invalid skill: {reason}")]
        InvalidSkill { reason: String },
        #[error("trace destinations not found: {names}")]
        UnknownTraceDestinations { names: String },
    }
);

area_error!(
    LlmProviderStoreError,
    {
        #[error("LLM provider connection {0} not found")]
        LlmProviderNotFound(Uuid),
        #[error("LLM provider conflict: {reason}")]
        LlmProviderConflict { reason: String },
        #[error("workflow {0} not found")]
        WorkflowNotFound(WorkflowId),
    }
);

area_error!(
    SkillStoreError,
    {
        #[error("skill {0} not found")]
        SkillNotFound(SkillId),
        #[error("skill name `{name}` already exists")]
        SkillNameConflict { name: String },
        #[error("invalid skill: {reason}")]
        InvalidSkill { reason: String },
    }
);

area_error!(
    McpStoreError,
    {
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
        #[error("workflow {0} not found")]
        WorkflowNotFound(WorkflowId),
    }
);
