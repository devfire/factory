//! Shared work-item backlog service used by `/v1/work-items` and `/ui/work-items`.

use std::sync::Arc;

use factory_core::identity::AuthContext;
use factory_core::ids::{IdempotencyKey, RepositoryId, WorkItemId, WorkflowId};
use factory_core::intake::{
    EnqueueOutcome, NewWorkItem, WorkItem, WorkItemCreator, WorkItemFilter, WorkItemPatch,
    WorkItemStatus, WorkItemStore, WorkPriority, WorkSourceKind, render_work_item_prompt,
    validate_work_item_run_inputs,
};
use factory_core::model::LimitCeiling;
use factory_core::ports::Clock;
use factory_core::repository::RepositoryStore;

use crate::dto::{forge_git_ref, reject_nul, validate_work_item_text};
use crate::error::ApiError;

/// Validated domain input for manually enqueuing a work item into the backlog.
#[derive(Debug, Clone)]
pub struct ManualWorkItemInput {
    pub repository_id: RepositoryId,
    pub title: String,
    pub body: String,
    pub prompt: Option<String>,
    pub target_ref: String,
    pub workflow_id: WorkflowId,
    pub verify_command: Vec<String>,
    pub limits: LimitCeiling,
    pub priority: WorkPriority,
    pub external_dedup_key: Option<String>,
    /// Client idempotency key; used as the dedup key when `external_dedup_key` is
    /// unset. Scoped per repository among active items, not per principal (#317 §6).
    pub idempotency_key: IdempotencyKey,
}

#[derive(Clone)]
pub struct WorkItemService {
    store: Arc<dyn WorkItemStore>,
    repositories: Arc<dyn RepositoryStore>,
    clock: Arc<dyn Clock>,
}

impl WorkItemService {
    #[must_use]
    pub fn new(
        store: Arc<dyn WorkItemStore>,
        repositories: Arc<dyn RepositoryStore>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            store,
            repositories,
            clock,
        }
    }

    /// Enqueues a manual work item into the prioritised backlog after checking
    /// `repository.settings.run_access` and validating run inputs.
    pub async fn submit_manual(
        &self,
        auth: &AuthContext,
        input: ManualWorkItemInput,
    ) -> Result<EnqueueOutcome, ApiError> {
        let repository = self
            .repositories
            .get_repository(auth, input.repository_id)
            .await?;
        if !repository.settings.run_access.permits(auth) {
            return Err(ApiError::forbidden(
                "you may not enqueue work against this repository",
            ));
        }
        let _ = forge_git_ref(&input.target_ref)?;
        // Derive a default title from the prompt (or body) when blank, so the
        // web form and `/v1` share one rule; then validate the result.
        let title = {
            let trimmed = input.title.trim();
            if trimmed.is_empty() {
                let source = input.prompt.as_deref().unwrap_or(&input.body);
                let derived: String = source
                    .lines()
                    .next()
                    .unwrap_or("")
                    .trim()
                    .chars()
                    .take(120)
                    .collect();
                if derived.is_empty() {
                    "Manual work item".to_owned()
                } else {
                    derived
                }
            } else {
                trimmed.to_owned()
            }
        };
        validate_work_item_text(&title, &input.body)?;
        // An explicit dedup key wins; otherwise the idempotency key deduplicates.
        let external_dedup_key = input
            .external_dedup_key
            .or_else(|| Some(input.idempotency_key.as_str().to_owned()));
        if let Some(ref key) = external_dedup_key {
            reject_nul(key, "external_dedup_key")?;
            if key.trim().is_empty() || key.len() > 255 || key.chars().any(char::is_control) {
                return Err(ApiError::unprocessable(
                    "external_dedup_key must be 1..=255 printable characters",
                ));
            }
            // `gh:issue:<n>` and `schedule:<uuid>` are the dedup namespaces of
            // GitHub-issue and schedule triggers; a manual item squatting on
            // either would block the real trigger for that issue/schedule.
            if key.starts_with("gh:issue:") || key.starts_with("schedule:") {
                return Err(ApiError::unprocessable(
                    "external_dedup_key must not use the reserved gh:issue: or schedule: prefix",
                ));
            }
        }
        let prompt = match input.prompt {
            Some(explicit) => explicit,
            None => render_work_item_prompt("", &title, &input.body, None, None),
        };
        let _limits = validate_work_item_run_inputs(&prompt, &input.verify_command, &input.limits)?;

        let new_item = NewWorkItem {
            tenant_id: auth.tenant_id,
            repository_id: input.repository_id,
            rule_id: None,
            schedule_id: None,
            source_id: None,
            source_kind: WorkSourceKind::Manual,
            external_dedup_key,
            external_id: None,
            external_url: None,
            external_issue_number: None,
            trigger_comment_id: None,
            title,
            body: input.body,
            prompt,
            target_ref: input.target_ref,
            workflow_id: input.workflow_id,
            verify_command: input.verify_command,
            limits: input.limits,
            priority: input.priority,
            initial_status: WorkItemStatus::Queued,
            triage_required: false,
            creator: WorkItemCreator::User {
                user_id: auth.user_id,
                login: auth.actor_label().to_owned(),
            },
        };
        Ok(self
            .store
            .enqueue_work_item(&new_item, self.clock.now())
            .await?)
    }

    pub async fn get(&self, auth: &AuthContext, id: WorkItemId) -> Result<WorkItem, ApiError> {
        Ok(self.store.get_work_item(auth, id).await?)
    }

    /// Whether `auth` may mutate `item` (requester or admin, plus the
    /// repository's `run_access`): the same rule `update`/`cancel`/`retry`
    /// enforce, so pages can hide controls the caller would be refused (#470).
    pub async fn may_modify(&self, auth: &AuthContext, item: &WorkItem) -> bool {
        self.require_mutation_access(auth, item).await.is_ok()
    }

    pub async fn list(
        &self,
        auth: &AuthContext,
        filter: &WorkItemFilter,
    ) -> Result<Vec<WorkItem>, ApiError> {
        Ok(self.store.list_work_items(auth, filter).await?)
    }

    /// Updates editable fields (priority). Requires `(is_admin || requester) && run_access`.
    pub async fn update(
        &self,
        auth: &AuthContext,
        id: WorkItemId,
        patch: &WorkItemPatch,
    ) -> Result<WorkItem, ApiError> {
        let item = self.store.get_work_item(auth, id).await?;
        self.require_mutation_access(auth, &item).await?;
        Ok(self
            .store
            .update_work_item(auth, id, patch, self.clock.now())
            .await?)
    }

    /// Cancels a queued or pending-triage work item. Requires `(is_admin || requester) && run_access`.
    pub async fn cancel(&self, auth: &AuthContext, id: WorkItemId) -> Result<WorkItem, ApiError> {
        let item = self.store.get_work_item(auth, id).await?;
        self.require_mutation_access(auth, &item).await?;
        Ok(self
            .store
            .cancel_work_item(auth, id, self.clock.now())
            .await?)
    }

    /// Retries a failed, timed-out, or cancelled work item. Requires `(is_admin || requester) && run_access`.
    pub async fn retry(&self, auth: &AuthContext, id: WorkItemId) -> Result<WorkItem, ApiError> {
        let item = self.store.get_work_item(auth, id).await?;
        self.require_mutation_access(auth, &item).await?;
        Ok(self
            .store
            .retry_work_item(auth, id, self.clock.now())
            .await?)
    }

    async fn require_mutation_access(
        &self,
        auth: &AuthContext,
        item: &WorkItem,
    ) -> Result<(), ApiError> {
        let is_requester = item.creator.user_id() == Some(auth.user_id);
        if !auth.role.is_admin() && !is_requester {
            return Err(ApiError::forbidden(
                "only the requester or a tenant admin may modify this work item",
            ));
        }
        let repo = self
            .repositories
            .get_repository(auth, item.repository_id)
            .await?;
        if !repo.settings.run_access.permits(auth) {
            return Err(ApiError::forbidden(
                "you may not manage work items for this repository",
            ));
        }
        Ok(())
    }
}
