//! Store errors split by area (#338): ports return their narrow area error,
//! [`SharedStoreError`] carries cross-cutting backend/conflict/invalid-data
//! failures, and [`StoreError`] remains the union for composing services.

use crate::error::{DomainError, ParseEnumError};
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
            #[error("idempotency conflict for scope `{scope}` key `{key}`: payload fingerprint mismatch")]
            IdempotencyConflict { scope: String, key: String },
            #[error("idempotency request still in progress for scope `{scope}` key `{key}`")]
            IdempotencyInProgress { scope: String, key: String },
            #[error("invalid state transition: {reason}")]
            InvalidTransition { reason: String },
            #[error("run budget exceeded: {reason}")]
            BudgetExceeded { reason: String },
            #[error("stale lease for task {task_id}: expected epoch {expected}")]
            StaleLease {
                task_id: TaskId,
                expected: LeaseEpoch,
            },
            $($variant)*
        }
    };
}

shared_store_error!(SharedStoreError, {});

impl SharedStoreError {
    #[must_use]
    pub const fn is_transient(&self) -> bool {
        matches!(self, Self::Backend { .. })
    }
}

impl From<ParseEnumError> for SharedStoreError {
    fn from(err: ParseEnumError) -> Self {
        Self::Decode {
            entity: err.kind,
            message: err.to_string(),
            source: Some(Box::new(err)),
        }
    }
}

macro_rules! area_error {
    ($name:ident, { $($variant:tt)* }) => {
        shared_store_error!($name, { $($variant)* });

        impl $name {
            #[must_use]
            pub const fn is_transient(&self) -> bool {
                matches!(self, Self::Backend { .. })
            }
        }

        impl From<SharedStoreError> for $name {
            fn from(err: SharedStoreError) -> Self {
                match err {
                    SharedStoreError::Domain(inner) => Self::Domain(inner),
                    SharedStoreError::Decode { entity, message, source } => Self::Decode { entity, message, source },
                    SharedStoreError::InvalidData { message } => Self::InvalidData { message },
                    SharedStoreError::Backend { message, source } => Self::Backend { message, source },
                    SharedStoreError::Forbidden { reason } => Self::Forbidden { reason },
                    SharedStoreError::IdempotencyConflict { scope, key } => Self::IdempotencyConflict { scope, key },
                    SharedStoreError::IdempotencyInProgress { scope, key } => Self::IdempotencyInProgress { scope, key },
                    SharedStoreError::InvalidTransition { reason } => Self::InvalidTransition { reason },
                    SharedStoreError::BudgetExceeded { reason } => Self::BudgetExceeded { reason },
                    SharedStoreError::StaleLease { task_id, expected } => Self::StaleLease { task_id, expected },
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
        #[error("skill {0} not found")]
        SkillNotFound(SkillId),
        #[error("skill name `{name}` already exists")]
        SkillNameConflict { name: String },
        #[error("invalid skill: {reason}")]
        InvalidSkill { reason: String },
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

/// Union of every area error, for services composing several ports.
#[derive(Debug, Error)]
pub enum StoreError {
    #[error("tenant `{0}` not found")]
    TenantNotFound(String),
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
    #[must_use]
    pub const fn is_transient(&self) -> bool {
        matches!(self, Self::Backend { .. })
    }
}

impl From<SharedStoreError> for StoreError {
    fn from(err: SharedStoreError) -> Self {
        match err {
            SharedStoreError::Domain(inner) => Self::Domain(inner),
            SharedStoreError::Decode {
                entity,
                message,
                source,
            } => Self::Decode {
                entity,
                message,
                source,
            },
            SharedStoreError::InvalidData { message } => Self::InvalidData { message },
            SharedStoreError::Backend { message, source } => Self::Backend { message, source },
            SharedStoreError::Forbidden { reason } => Self::Forbidden { reason },
            SharedStoreError::IdempotencyConflict { scope, key } => {
                Self::IdempotencyConflict { scope, key }
            }
            SharedStoreError::IdempotencyInProgress { scope, key } => {
                Self::IdempotencyInProgress { scope, key }
            }
            SharedStoreError::InvalidTransition { reason } => Self::InvalidTransition { reason },
            SharedStoreError::BudgetExceeded { reason } => Self::BudgetExceeded { reason },
            SharedStoreError::StaleLease { task_id, expected } => {
                Self::StaleLease { task_id, expected }
            }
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

macro_rules! impl_store_from {
    ($name:ident, { $($arm:tt)* }) => {
        impl From<$name> for StoreError {
            fn from(err: $name) -> Self {
                match err {
                    $name::Domain(inner) => Self::Domain(inner),
                    $name::Decode { entity, message, source } => Self::Decode { entity, message, source },
                    $name::InvalidData { message } => Self::InvalidData { message },
                    $name::Backend { message, source } => Self::Backend { message, source },
                    $name::Forbidden { reason } => Self::Forbidden { reason },
                    $name::IdempotencyConflict { scope, key } => Self::IdempotencyConflict { scope, key },
                    $name::IdempotencyInProgress { scope, key } => Self::IdempotencyInProgress { scope, key },
                    $name::InvalidTransition { reason } => Self::InvalidTransition { reason },
                    $name::BudgetExceeded { reason } => Self::BudgetExceeded { reason },
                    $name::StaleLease { task_id, expected } => Self::StaleLease { task_id, expected },
                    $($arm)*
                }
            }
        }
    };
}

impl_store_from!(IdentityStoreError, {
    IdentityStoreError::TenantNotFound(inner) => Self::TenantNotFound(inner),
    IdentityStoreError::IdentityNotFound(inner) => Self::IdentityNotFound(inner),
    IdentityStoreError::IdentityConflict { reason } => Self::IdentityConflict { reason },
});

impl_store_from!(RepositoryStoreError, {
    RepositoryStoreError::RepositoryNotFound(inner) => Self::RepositoryNotFound(inner),
    RepositoryStoreError::ForgeConnectionNotFound(inner) => Self::ForgeConnectionNotFound(inner),
    RepositoryStoreError::RepositoryConflict { reason } => Self::RepositoryConflict { reason },
    RepositoryStoreError::InvalidRepositoryRequest { reason } => Self::InvalidRepositoryRequest { reason },
});

impl_store_from!(IntakeStoreError, {
    IntakeStoreError::WorkItemNotFound(inner) => Self::WorkItemNotFound(inner),
    IntakeStoreError::WorkItemConflict { reason } => Self::WorkItemConflict { reason },
    IntakeStoreError::IntakeRuleNotFound(inner) => Self::IntakeRuleNotFound(inner),
    IntakeStoreError::IntakeRuleConflict { reason } => Self::IntakeRuleConflict { reason },
    IntakeStoreError::InvalidIntakeRequest { reason } => Self::InvalidIntakeRequest { reason },
    IntakeStoreError::ScheduleNotFound(inner) => Self::ScheduleNotFound(inner),
    IntakeStoreError::ScheduleConflict { reason } => Self::ScheduleConflict { reason },
    IntakeStoreError::RepositoryNotFound(inner) => Self::RepositoryNotFound(inner),
    IntakeStoreError::WorkflowNotFound(inner) => Self::WorkflowNotFound(inner),
    IntakeStoreError::WorkflowArchived(inner) => Self::WorkflowArchived(inner),
});

impl_store_from!(RunStoreError, {
    RunStoreError::RunNotFound(inner) => Self::RunNotFound(inner),
    RunStoreError::TaskNotFound(inner) => Self::TaskNotFound(inner),
    RunStoreError::ApprovalNotFound(inner) => Self::ApprovalNotFound(inner),
    RunStoreError::ArtifactNotFound(inner) => Self::ArtifactNotFound(inner),
    RunStoreError::WorkflowNotFound(inner) => Self::WorkflowNotFound(inner),
    RunStoreError::WorkflowRevisionNotFound { workflow_id, revision } => Self::WorkflowRevisionNotFound { workflow_id, revision },
    RunStoreError::WorkflowNameConflict { name } => Self::WorkflowNameConflict { name },
    RunStoreError::WorkflowRevisionConflict { workflow_id, expected, actual } => Self::WorkflowRevisionConflict { workflow_id, expected, actual },
    RunStoreError::WorkflowArchived(inner) => Self::WorkflowArchived(inner),
    RunStoreError::WorkflowNameMismatch { workflow_id, expected, actual } => Self::WorkflowNameMismatch { workflow_id, expected, actual },
    RunStoreError::RepositoryNotFound(inner) => Self::RepositoryNotFound(inner),
    RunStoreError::InvalidRepositoryRequest { reason } => Self::InvalidRepositoryRequest { reason },
    RunStoreError::LlmProviderNotFound(inner) => Self::LlmProviderNotFound(inner),
    RunStoreError::LlmProviderConflict { reason } => Self::LlmProviderConflict { reason },
    RunStoreError::McpServerNotFound(inner) => Self::McpServerNotFound(inner),
    RunStoreError::McpServerNameConflict { name } => Self::McpServerNameConflict { name },
    RunStoreError::InvalidMcpServer { reason } => Self::InvalidMcpServer { reason },
    RunStoreError::McpServerNotConnected(inner) => Self::McpServerNotConnected(inner),
    RunStoreError::McpServerConfigChanged(inner) => Self::McpServerConfigChanged(inner),
    RunStoreError::McpServerNotBound(inner) => Self::McpServerNotBound(inner),
    RunStoreError::McpToolOutsideBindingCeiling { tool } => Self::McpToolOutsideBindingCeiling { tool },
    RunStoreError::SkillNotFound(inner) => Self::SkillNotFound(inner),
    RunStoreError::SkillNameConflict { name } => Self::SkillNameConflict { name },
    RunStoreError::InvalidSkill { reason } => Self::InvalidSkill { reason },
});

impl_store_from!(LlmProviderStoreError, {
    LlmProviderStoreError::LlmProviderNotFound(inner) => Self::LlmProviderNotFound(inner),
    LlmProviderStoreError::LlmProviderConflict { reason } => Self::LlmProviderConflict { reason },
    LlmProviderStoreError::WorkflowNotFound(inner) => Self::WorkflowNotFound(inner),
});

impl_store_from!(SkillStoreError, {
    SkillStoreError::SkillNotFound(inner) => Self::SkillNotFound(inner),
    SkillStoreError::SkillNameConflict { name } => Self::SkillNameConflict { name },
    SkillStoreError::InvalidSkill { reason } => Self::InvalidSkill { reason },
});

impl_store_from!(McpStoreError, {
    McpStoreError::McpServerNotFound(inner) => Self::McpServerNotFound(inner),
    McpStoreError::McpServerNameConflict { name } => Self::McpServerNameConflict { name },
    McpStoreError::InvalidMcpServer { reason } => Self::InvalidMcpServer { reason },
    McpStoreError::McpServerNotConnected(inner) => Self::McpServerNotConnected(inner),
    McpStoreError::McpServerConfigChanged(inner) => Self::McpServerConfigChanged(inner),
    McpStoreError::McpServerNotBound(inner) => Self::McpServerNotBound(inner),
    McpStoreError::McpToolOutsideBindingCeiling { tool } => Self::McpToolOutsideBindingCeiling { tool },
    McpStoreError::WorkflowNotFound(inner) => Self::WorkflowNotFound(inner),
});
/// Cross-area conversions for store-pg impls that legitimately check another
/// area's entities (intake validates workflow/repository refs, LLM bindings
/// check workflows, runs lock repositories). Variants outside the checked set
/// cannot occur at those call sites; they collapse to a generic refusal.
impl From<RunStoreError> for IntakeStoreError {
    fn from(err: RunStoreError) -> Self {
        match err {
            RunStoreError::WorkflowNotFound(id) => Self::WorkflowNotFound(id),
            RunStoreError::WorkflowArchived(id) => Self::WorkflowArchived(id),
            RunStoreError::Domain(inner) => Self::Domain(inner),
            RunStoreError::Decode {
                entity,
                message,
                source,
            } => Self::Decode {
                entity,
                message,
                source,
            },
            RunStoreError::InvalidData { message } => Self::InvalidData { message },
            RunStoreError::Backend { message, source } => Self::Backend { message, source },
            RunStoreError::Forbidden { reason } => Self::Forbidden { reason },
            RunStoreError::IdempotencyConflict { scope, key } => {
                Self::IdempotencyConflict { scope, key }
            }
            RunStoreError::IdempotencyInProgress { scope, key } => {
                Self::IdempotencyInProgress { scope, key }
            }
            RunStoreError::InvalidTransition { reason } => Self::InvalidTransition { reason },
            RunStoreError::BudgetExceeded { reason } => Self::BudgetExceeded { reason },
            RunStoreError::StaleLease { task_id, expected } => {
                Self::StaleLease { task_id, expected }
            }
            other @ (RunStoreError::RunNotFound(_)
            | RunStoreError::TaskNotFound(_)
            | RunStoreError::ApprovalNotFound(_)
            | RunStoreError::ArtifactNotFound(_)
            | RunStoreError::WorkflowRevisionNotFound { .. }
            | RunStoreError::WorkflowNameConflict { .. }
            | RunStoreError::WorkflowRevisionConflict { .. }
            | RunStoreError::WorkflowNameMismatch { .. }
            | RunStoreError::RepositoryNotFound(_)
            | RunStoreError::InvalidRepositoryRequest { .. }
            | RunStoreError::LlmProviderNotFound(_)
            | RunStoreError::LlmProviderConflict { .. }
            | RunStoreError::McpServerNotFound(_)
            | RunStoreError::McpServerNameConflict { .. }
            | RunStoreError::InvalidMcpServer { .. }
            | RunStoreError::McpServerNotConnected(_)
            | RunStoreError::McpServerConfigChanged(_)
            | RunStoreError::McpServerNotBound(_)
            | RunStoreError::McpToolOutsideBindingCeiling { .. }
            | RunStoreError::SkillNotFound(_)
            | RunStoreError::SkillNameConflict { .. }
            | RunStoreError::InvalidSkill { .. }) => Self::InvalidIntakeRequest {
                reason: other.to_string(),
            },
        }
    }
}

impl From<RepositoryStoreError> for IntakeStoreError {
    fn from(err: RepositoryStoreError) -> Self {
        match err {
            RepositoryStoreError::RepositoryNotFound(id) => Self::RepositoryNotFound(id),
            RepositoryStoreError::Domain(inner) => Self::Domain(inner),
            RepositoryStoreError::Decode {
                entity,
                message,
                source,
            } => Self::Decode {
                entity,
                message,
                source,
            },
            RepositoryStoreError::InvalidData { message } => Self::InvalidData { message },
            RepositoryStoreError::Backend { message, source } => Self::Backend { message, source },
            RepositoryStoreError::Forbidden { reason } => Self::Forbidden { reason },
            RepositoryStoreError::IdempotencyConflict { scope, key } => {
                Self::IdempotencyConflict { scope, key }
            }
            RepositoryStoreError::IdempotencyInProgress { scope, key } => {
                Self::IdempotencyInProgress { scope, key }
            }
            RepositoryStoreError::InvalidTransition { reason } => {
                Self::InvalidTransition { reason }
            }
            RepositoryStoreError::BudgetExceeded { reason } => Self::BudgetExceeded { reason },
            RepositoryStoreError::StaleLease { task_id, expected } => {
                Self::StaleLease { task_id, expected }
            }
            other @ (RepositoryStoreError::ForgeConnectionNotFound(_)
            | RepositoryStoreError::RepositoryConflict { .. }
            | RepositoryStoreError::InvalidRepositoryRequest { .. }) => {
                Self::InvalidIntakeRequest {
                    reason: other.to_string(),
                }
            }
        }
    }
}

impl From<RunStoreError> for LlmProviderStoreError {
    fn from(err: RunStoreError) -> Self {
        match err {
            RunStoreError::WorkflowNotFound(id) => Self::WorkflowNotFound(id),
            RunStoreError::Domain(inner) => Self::Domain(inner),
            RunStoreError::Decode {
                entity,
                message,
                source,
            } => Self::Decode {
                entity,
                message,
                source,
            },
            RunStoreError::InvalidData { message } => Self::InvalidData { message },
            RunStoreError::Backend { message, source } => Self::Backend { message, source },
            RunStoreError::Forbidden { reason } => Self::Forbidden { reason },
            RunStoreError::IdempotencyConflict { scope, key } => {
                Self::IdempotencyConflict { scope, key }
            }
            RunStoreError::IdempotencyInProgress { scope, key } => {
                Self::IdempotencyInProgress { scope, key }
            }
            RunStoreError::InvalidTransition { reason } => Self::InvalidTransition { reason },
            RunStoreError::BudgetExceeded { reason } => Self::BudgetExceeded { reason },
            RunStoreError::StaleLease { task_id, expected } => {
                Self::StaleLease { task_id, expected }
            }
            other @ (RunStoreError::RunNotFound(_)
            | RunStoreError::TaskNotFound(_)
            | RunStoreError::ApprovalNotFound(_)
            | RunStoreError::ArtifactNotFound(_)
            | RunStoreError::WorkflowRevisionNotFound { .. }
            | RunStoreError::WorkflowNameConflict { .. }
            | RunStoreError::WorkflowRevisionConflict { .. }
            | RunStoreError::WorkflowArchived(_)
            | RunStoreError::WorkflowNameMismatch { .. }
            | RunStoreError::RepositoryNotFound(_)
            | RunStoreError::InvalidRepositoryRequest { .. }
            | RunStoreError::LlmProviderNotFound(_)
            | RunStoreError::LlmProviderConflict { .. }
            | RunStoreError::McpServerNotFound(_)
            | RunStoreError::McpServerNameConflict { .. }
            | RunStoreError::InvalidMcpServer { .. }
            | RunStoreError::McpServerNotConnected(_)
            | RunStoreError::McpServerConfigChanged(_)
            | RunStoreError::McpServerNotBound(_)
            | RunStoreError::McpToolOutsideBindingCeiling { .. }
            | RunStoreError::SkillNotFound(_)
            | RunStoreError::SkillNameConflict { .. }
            | RunStoreError::InvalidSkill { .. }) => Self::InvalidData {
                message: other.to_string(),
            },
        }
    }
}

impl From<RepositoryStoreError> for RunStoreError {
    fn from(err: RepositoryStoreError) -> Self {
        match err {
            RepositoryStoreError::RepositoryNotFound(id) => Self::RepositoryNotFound(id),
            RepositoryStoreError::Domain(inner) => Self::Domain(inner),
            RepositoryStoreError::Decode {
                entity,
                message,
                source,
            } => Self::Decode {
                entity,
                message,
                source,
            },
            RepositoryStoreError::InvalidData { message } => Self::InvalidData { message },
            RepositoryStoreError::Backend { message, source } => Self::Backend { message, source },
            RepositoryStoreError::Forbidden { reason } => Self::Forbidden { reason },
            RepositoryStoreError::IdempotencyConflict { scope, key } => {
                Self::IdempotencyConflict { scope, key }
            }
            RepositoryStoreError::IdempotencyInProgress { scope, key } => {
                Self::IdempotencyInProgress { scope, key }
            }
            RepositoryStoreError::InvalidTransition { reason } => {
                Self::InvalidTransition { reason }
            }
            RepositoryStoreError::BudgetExceeded { reason } => Self::BudgetExceeded { reason },
            RepositoryStoreError::StaleLease { task_id, expected } => {
                Self::StaleLease { task_id, expected }
            }
            other @ (RepositoryStoreError::ForgeConnectionNotFound(_)
            | RepositoryStoreError::RepositoryConflict { .. }
            | RepositoryStoreError::InvalidRepositoryRequest { .. }) => Self::InvalidData {
                message: other.to_string(),
            },
        }
    }
}

impl From<RunStoreError> for McpStoreError {
    fn from(err: RunStoreError) -> Self {
        match err {
            RunStoreError::WorkflowNotFound(id) => Self::WorkflowNotFound(id),
            RunStoreError::Domain(inner) => Self::Domain(inner),
            RunStoreError::Decode {
                entity,
                message,
                source,
            } => Self::Decode {
                entity,
                message,
                source,
            },
            RunStoreError::InvalidData { message } => Self::InvalidData { message },
            RunStoreError::Backend { message, source } => Self::Backend { message, source },
            RunStoreError::Forbidden { reason } => Self::Forbidden { reason },
            RunStoreError::IdempotencyConflict { scope, key } => {
                Self::IdempotencyConflict { scope, key }
            }
            RunStoreError::IdempotencyInProgress { scope, key } => {
                Self::IdempotencyInProgress { scope, key }
            }
            RunStoreError::InvalidTransition { reason } => Self::InvalidTransition { reason },
            RunStoreError::BudgetExceeded { reason } => Self::BudgetExceeded { reason },
            RunStoreError::StaleLease { task_id, expected } => {
                Self::StaleLease { task_id, expected }
            }
            other @ (RunStoreError::RunNotFound(_)
            | RunStoreError::TaskNotFound(_)
            | RunStoreError::ApprovalNotFound(_)
            | RunStoreError::ArtifactNotFound(_)
            | RunStoreError::WorkflowRevisionNotFound { .. }
            | RunStoreError::WorkflowNameConflict { .. }
            | RunStoreError::WorkflowRevisionConflict { .. }
            | RunStoreError::WorkflowArchived(_)
            | RunStoreError::WorkflowNameMismatch { .. }
            | RunStoreError::RepositoryNotFound(_)
            | RunStoreError::InvalidRepositoryRequest { .. }
            | RunStoreError::LlmProviderNotFound(_)
            | RunStoreError::LlmProviderConflict { .. }
            | RunStoreError::McpServerNotFound(_)
            | RunStoreError::McpServerNameConflict { .. }
            | RunStoreError::InvalidMcpServer { .. }
            | RunStoreError::McpServerNotConnected(_)
            | RunStoreError::McpServerConfigChanged(_)
            | RunStoreError::McpServerNotBound(_)
            | RunStoreError::McpToolOutsideBindingCeiling { .. }
            | RunStoreError::SkillNotFound(_)
            | RunStoreError::SkillNameConflict { .. }
            | RunStoreError::InvalidSkill { .. }) => Self::InvalidData {
                message: other.to_string(),
            },
        }
    }
}
