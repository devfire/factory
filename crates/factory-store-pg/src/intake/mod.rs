//! PostgreSQL persistence for work intake (issue #146): work items, intake
//! rules, lock-free-ref-then-atomic backlog dispatch, and the generation-fenced
//! coalesced status outbox.

use factory_core::error::{IntakeStoreError, RunStoreError};

pub(crate) mod dispatch;
pub(crate) mod outbox;
pub(crate) mod rules;
mod schedule_fire;
mod schedule_rows;
mod schedules;
pub(crate) mod webhooks;
pub(crate) mod work_item_rows;
pub(crate) mod work_items;

/// Maps a run-creation failure during backlog dispatch into [`IntakeStoreError`]
/// without a global lossy `From` impl: shared/transient errors and matching
/// entity variants keep their exact identity, and non-transient run-creation
/// refusals (unconnected MCP server, missing skill, etc.) become permanent
/// `InvalidIntakeRequest` failures carrying the human-readable reason.
pub(super) fn map_dispatch_run_error(err: RunStoreError) -> IntakeStoreError {
    match err {
        RunStoreError::WorkflowNotFound(id) => IntakeStoreError::WorkflowNotFound(id),
        RunStoreError::WorkflowArchived(id) => IntakeStoreError::WorkflowArchived(id),
        RunStoreError::RepositoryNotFound(id) => IntakeStoreError::RepositoryNotFound(id),
        RunStoreError::Domain(inner) => IntakeStoreError::Domain(inner),
        RunStoreError::Decode {
            entity,
            message,
            source,
        } => IntakeStoreError::Decode {
            entity,
            message,
            source,
        },
        RunStoreError::InvalidData { message } => IntakeStoreError::InvalidData { message },
        RunStoreError::Backend { message, source } => IntakeStoreError::Backend { message, source },
        RunStoreError::Forbidden { reason } => IntakeStoreError::Forbidden { reason },
        RunStoreError::InvalidTransition { reason } => {
            IntakeStoreError::InvalidTransition { reason }
        }
        other @ (RunStoreError::RunNotFound(_)
        | RunStoreError::TaskNotFound(_)
        | RunStoreError::ApprovalNotFound(_)
        | RunStoreError::ArtifactNotFound(_)
        | RunStoreError::WorkflowRevisionNotFound { .. }
        | RunStoreError::WorkflowNameConflict { .. }
        | RunStoreError::WorkflowRevisionConflict { .. }
        | RunStoreError::WorkflowNameMismatch { .. }
        | RunStoreError::IdempotencyConflict { .. }
        | RunStoreError::IdempotencyInProgress { .. }
        | RunStoreError::BudgetExceeded { .. }
        | RunStoreError::StaleLease { .. }
        | RunStoreError::InvalidRepositoryRequest { .. }
        | RunStoreError::LlmProviderNotFound(_)
        | RunStoreError::LlmProviderConflict { .. }
        | RunStoreError::McpServerNotFound(_)
        | RunStoreError::InvalidMcpServer { .. }
        | RunStoreError::McpServerNotConnected(_)
        | RunStoreError::McpToolOutsideBindingCeiling { .. }
        | RunStoreError::InvalidSkill { .. }
        | RunStoreError::UnknownTraceDestinations { .. }) => {
            IntakeStoreError::InvalidIntakeRequest {
                reason: other.to_string(),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use factory_core::ids::{RepositoryId, WorkflowId};
    use uuid::Uuid;

    #[test]
    fn dispatch_run_error_preserves_transient_and_shared_entities() {
        let repo = RepositoryId::new();
        assert!(matches!(
            map_dispatch_run_error(RunStoreError::RepositoryNotFound(repo)),
            IntakeStoreError::RepositoryNotFound(id) if id == repo
        ));
        let wf = WorkflowId::new();
        assert!(matches!(
            map_dispatch_run_error(RunStoreError::WorkflowArchived(wf)),
            IntakeStoreError::WorkflowArchived(id) if id == wf
        ));
        let transient = map_dispatch_run_error(RunStoreError::Backend {
            message: "db down".to_owned(),
            source: None,
        });
        assert!(transient.is_transient());

        let unconnected =
            map_dispatch_run_error(RunStoreError::McpServerNotConnected(Uuid::from_u128(9)));
        assert!(!unconnected.is_transient());
        assert!(matches!(
            unconnected,
            IntakeStoreError::InvalidIntakeRequest { reason } if reason.contains("not connected")
        ));
    }
}
