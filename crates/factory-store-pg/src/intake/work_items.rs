//! PostgreSQL [`WorkItemStore`] implementation (CRUD, cancel, retry, dedup).

use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use factory_core::error::IntakeStoreError;
use factory_core::identity::AuthContext;
use factory_core::ids::{CommitSha, WorkItemId};
use factory_core::intake::{
    DispatchCandidate, DispatchOutcome, EnqueueOutcome, MAX_WORK_ITEMS_PAGE_QUERY, NewWorkItem,
    WorkItem, WorkItemFilter, WorkItemPatch, WorkItemStatus, WorkItemStore, WorkPriority,
};
use uuid::Uuid;

use crate::PgStore;
use crate::db::{is_unique_violation, map_sqlx_err, work_item_status_values};
use crate::intake::outbox::sync_outbox_tx;
use crate::intake::work_item_rows::{
    WORK_ITEM_COLUMNS, WorkItemRow, check_active_enqueue_preconditions_tx, enqueue_work_item_tx,
    inactive_automation_tx,
};

#[async_trait]
impl WorkItemStore for PgStore {
    async fn enqueue_work_item(
        &self,
        item: &NewWorkItem,
        now: DateTime<Utc>,
    ) -> Result<EnqueueOutcome, IntakeStoreError> {
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;
        let outcome = enqueue_work_item_tx(&mut tx, item, now).await?;
        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(outcome)
    }

    async fn get_work_item(
        &self,
        auth: &AuthContext,
        id: WorkItemId,
    ) -> Result<WorkItem, IntakeStoreError> {
        sqlx::query_as::<_, WorkItemRow>(&format!(
            "SELECT {WORK_ITEM_COLUMNS} FROM work_items WHERE tenant_id = $1 AND id = $2"
        ))
        .bind(auth.tenant_id)
        .bind(id.as_uuid())
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_err)?
        .ok_or(IntakeStoreError::WorkItemNotFound(id))?
        .into_domain()
        .map_err(Into::into)
    }

    async fn list_work_items(
        &self,
        auth: &AuthContext,
        filter: &WorkItemFilter,
    ) -> Result<Vec<WorkItem>, IntakeStoreError> {
        let limit = i64::from(filter.limit.clamp(1, MAX_WORK_ITEMS_PAGE_QUERY));
        // Empty status list means every status; otherwise match any of them.
        let statuses: Option<Vec<String>> = (!filter.statuses.is_empty()).then(|| {
            filter
                .statuses
                .iter()
                .map(WorkItemStatus::as_str)
                .map(String::from)
                .collect()
        });
        let priority_score = filter.priority.map(WorkPriority::as_score);
        let (after_priority, after_at, after_id) = filter.after.map_or((None, None, None), |c| {
            (Some(c.priority), Some(c.created_at), Some(c.id.as_uuid()))
        });
        let rows = sqlx::query_as::<_, WorkItemRow>(&format!(
            "SELECT {WORK_ITEM_COLUMNS} FROM work_items \
             WHERE tenant_id = $1 \
               AND ($2::text[] IS NULL OR status = ANY($2)) \
               AND ($3::uuid IS NULL OR repository_id = $3) \
               AND ($4::smallint IS NULL OR priority = $4) \
               AND ($5::smallint IS NULL \
                    OR priority < $5 \
                    OR (priority = $5 AND created_at > $6) \
                    OR (priority = $5 AND created_at = $6 AND id > $7)) \
             ORDER BY priority DESC, created_at ASC, id ASC \
             LIMIT $8"
        ))
        .bind(auth.tenant_id)
        .bind(statuses)
        .bind(filter.repository_id.map(|r| r.as_uuid()))
        .bind(priority_score)
        .bind(after_priority)
        .bind(after_at)
        .bind(after_id)
        .bind(limit)
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        rows.into_iter()
            .map(|row| row.into_domain().map_err(Into::into))
            .collect()
    }

    async fn update_work_item(
        &self,
        auth: &AuthContext,
        id: WorkItemId,
        patch: &WorkItemPatch,
        now: DateTime<Utc>,
    ) -> Result<WorkItem, IntakeStoreError> {
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;
        let current = sqlx::query_as::<_, WorkItemRow>(&format!(
            "SELECT {WORK_ITEM_COLUMNS} FROM work_items \
             WHERE tenant_id = $1 AND id = $2 FOR UPDATE"
        ))
        .bind(auth.tenant_id)
        .bind(id.as_uuid())
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx_err)?
        .ok_or(IntakeStoreError::WorkItemNotFound(id))?
        .into_domain()?;

        let priority = patch.priority.unwrap_or(current.priority);
        let updated = sqlx::query_as::<_, WorkItemRow>(&format!(
            "UPDATE work_items SET priority = $1, updated_at = $2 \
             WHERE tenant_id = $3 AND id = $4 RETURNING {WORK_ITEM_COLUMNS}"
        ))
        .bind(priority.as_score())
        .bind(now)
        .bind(auth.tenant_id)
        .bind(id.as_uuid())
        .fetch_one(&mut *tx)
        .await
        .map_err(map_sqlx_err)?
        .into_domain()?;
        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(updated)
    }

    async fn cancel_work_item(
        &self,
        auth: &AuthContext,
        id: WorkItemId,
        now: DateTime<Utc>,
    ) -> Result<WorkItem, IntakeStoreError> {
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;
        let current = sqlx::query_as::<_, WorkItemRow>(&format!(
            "SELECT {WORK_ITEM_COLUMNS} FROM work_items \
             WHERE tenant_id = $1 AND id = $2 FOR UPDATE"
        ))
        .bind(auth.tenant_id)
        .bind(id.as_uuid())
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx_err)?
        .ok_or(IntakeStoreError::WorkItemNotFound(id))?
        .into_domain()?;

        if !current.status.is_cancellable() {
            return Err(IntakeStoreError::WorkItemConflict {
                reason: format!(
                    "work item {id} in status `{}` cannot be cancelled",
                    current.status.as_str()
                ),
            });
        }
        let updated = sqlx::query_as::<_, WorkItemRow>(&format!(
            "UPDATE work_items SET status = 'cancelled', status_detail = 'cancelled by user', \
                    updated_at = $1 \
             WHERE tenant_id = $2 AND id = $3 RETURNING {WORK_ITEM_COLUMNS}"
        ))
        .bind(now)
        .bind(auth.tenant_id)
        .bind(id.as_uuid())
        .fetch_one(&mut *tx)
        .await
        .map_err(map_sqlx_err)?
        .into_domain()?;
        sync_outbox_tx(
            &mut tx,
            auth.tenant_id,
            id,
            &updated.source_kind,
            updated.external_issue_number,
        )
        .await?;
        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(updated)
    }

    #[allow(clippy::too_many_lines)]
    async fn retry_work_item(
        &self,
        auth: &AuthContext,
        id: WorkItemId,
        now: DateTime<Utc>,
    ) -> Result<WorkItem, IntakeStoreError> {
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;
        // Peek without locking to learn the repository and workflow, then
        // run the enqueue preconditions (repository FOR SHARE first, per
        // the canonical lock order) before locking the work item itself,
        // so a retry cannot strand an item on an archived repository,
        // resurrect one for an archived workflow, or exceed the
        // per-tenant active-item cap.
        let peeked = sqlx::query_as::<_, WorkItemRow>(&format!(
            "SELECT {WORK_ITEM_COLUMNS} FROM work_items \
             WHERE tenant_id = $1 AND id = $2"
        ))
        .bind(auth.tenant_id)
        .bind(id.as_uuid())
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx_err)?
        .ok_or(IntakeStoreError::WorkItemNotFound(id))?
        .into_domain()?;
        if !peeked.status.is_retryable() {
            return Err(IntakeStoreError::WorkItemConflict {
                reason: format!(
                    "work item {id} in status `{}` cannot be retried",
                    peeked.status.as_str()
                ),
            });
        }
        if check_active_enqueue_preconditions_tx(
            &mut tx,
            peeked.tenant_id,
            peeked.repository_id,
            peeked.workflow_id,
            &peeked.prompt,
            &peeked.verify_command,
            &peeked.limits,
        )
        .await?
        {
            return Err(IntakeStoreError::WorkItemConflict {
                reason: "tenant reached max active work items".to_owned(),
            });
        }

        let current = sqlx::query_as::<_, WorkItemRow>(&format!(
            "SELECT {WORK_ITEM_COLUMNS} FROM work_items \
             WHERE tenant_id = $1 AND id = $2 FOR UPDATE"
        ))
        .bind(auth.tenant_id)
        .bind(id.as_uuid())
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx_err)?
        .ok_or(IntakeStoreError::WorkItemNotFound(id))?
        .into_domain()?;

        if !current.status.is_retryable() {
            return Err(IntakeStoreError::WorkItemConflict {
                reason: format!(
                    "work item {id} in status `{}` cannot be retried",
                    current.status.as_str()
                ),
            });
        }
        // Refuse with the reason when the automation that created the item
        // is disabled or archived: dispatch would fail it unconditionally,
        // so accepting the retry would only strand it in `queued`.
        if let Some(reason) = inactive_automation_tx(&mut tx, &current).await? {
            return Err(IntakeStoreError::WorkItemConflict {
                reason: reason.to_owned(),
            });
        }
        let target_status = if current.triage_required && !current.triage_passed {
            WorkItemStatus::PendingTriage
        } else {
            WorkItemStatus::Queued
        };

        let updated = sqlx::query_as::<_, WorkItemRow>(&format!(
            "UPDATE work_items w \
             SET status = $1, status_detail = NULL, dispatch_error_count = 0, \
                 run_id = NULL, next_dispatch_at = $2, updated_at = $2 \
             WHERE w.tenant_id = $3 AND w.id = $4 \
               AND (w.external_dedup_key IS NULL OR NOT EXISTS ( \
                   SELECT 1 FROM work_items o \
                   WHERE o.tenant_id = w.tenant_id AND o.repository_id = w.repository_id \
                     AND o.external_dedup_key = w.external_dedup_key AND o.id <> w.id \
                     AND o.status = ANY($5) \
               )) \
             RETURNING {WORK_ITEM_COLUMNS}"
        ))
        .bind(target_status.as_str())
        .bind(now)
        .bind(auth.tenant_id)
        .bind(id.as_uuid())
        .bind(work_item_status_values(&WorkItemStatus::ACTIVE))
        .fetch_optional(&mut *tx)
        .await
        .map_err(|err| {
            // An enqueue that inserted but has not committed is invisible
            // to the NOT EXISTS above; the UPDATE then waits on the
            // partial unique index and fails with 23505. That is the same
            // conflict, not a backend error.
            if is_unique_violation(&err, Some("idx_work_items_active_dedup")) {
                IntakeStoreError::WorkItemConflict {
                    reason: "an active work item already exists for the same deduplication key"
                        .to_owned(),
                }
            } else {
                IntakeStoreError::from(map_sqlx_err(err))
            }
        })?;

        let Some(row) = updated else {
            return Err(IntakeStoreError::WorkItemConflict {
                reason: "an active work item already exists for the same deduplication key"
                    .to_owned(),
            });
        };
        let item = row.into_domain()?;
        sync_outbox_tx(
            &mut tx,
            auth.tenant_id,
            id,
            &item.source_kind,
            item.external_issue_number,
        )
        .await?;
        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(item)
    }

    async fn list_dispatch_candidates(
        &self,
        now: DateTime<Utc>,
        limit: u32,
    ) -> Result<Vec<DispatchCandidate>, IntakeStoreError> {
        self.list_dispatch_candidates_inner(now, limit).await
    }

    async fn dispatch_work_item(
        &self,
        candidate: &DispatchCandidate,
        base_commit_sha: &CommitSha,
        now: DateTime<Utc>,
    ) -> Result<DispatchOutcome, IntakeStoreError> {
        self.dispatch_work_item_inner(candidate, base_commit_sha, now)
            .await
    }

    async fn next_dispatch_due(
        &self,
        now: DateTime<Utc>,
    ) -> Result<Option<Duration>, IntakeStoreError> {
        let millis: Option<i64> = sqlx::query_scalar(
            "SELECT (EXTRACT(EPOCH FROM MIN(next_dispatch_at) - $1) * 1000)::BIGINT \
             FROM work_items WHERE status = 'queued' AND next_dispatch_at > $1",
        )
        .bind(now)
        .fetch_one(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        Ok(crate::db::due_in(millis))
    }

    async fn defer_dispatch_retry(
        &self,
        tenant_id: Uuid,
        id: WorkItemId,
        next_dispatch_at: DateTime<Utc>,
        reason: &str,
        now: DateTime<Utc>,
    ) -> Result<(), IntakeStoreError> {
        self.defer_dispatch_retry_inner(tenant_id, id, next_dispatch_at, reason, now)
            .await
    }

    async fn fail_dispatch_permanent(
        &self,
        tenant_id: Uuid,
        id: WorkItemId,
        reason: &str,
        now: DateTime<Utc>,
    ) -> Result<(), IntakeStoreError> {
        self.fail_dispatch_permanent_inner(tenant_id, id, reason, now)
            .await
    }
}
