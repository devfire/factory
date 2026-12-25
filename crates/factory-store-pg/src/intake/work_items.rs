//! PostgreSQL [`WorkItemStore`] implementation (CRUD, cancel, retry, dedup).

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use factory_core::error::StoreError;
use factory_core::events::ChangeEvent;
use factory_core::identity::AuthContext;
use factory_core::ids::{CommitSha, RepositoryId, WorkItemId};
use factory_core::intake::{
    DispatchCandidate, DispatchOutcome, EnqueueOutcome, MAX_WORK_ITEMS_PAGE, NewWorkItem, WorkItem,
    WorkItemFilter, WorkItemPatch, WorkItemStatus, WorkItemStore, WorkPriority, WorkSourceKind,
};
use uuid::Uuid;

use crate::PgStore;
use crate::db::{map_sqlx_err, notify_change_tx};
use crate::intake::outbox::upsert_outbox_tx;
use crate::intake::work_item_rows::{
    WORK_ITEM_COLUMNS, WorkItemRow, check_active_enqueue_preconditions_tx, enqueue_work_item_tx,
};

#[async_trait]
impl WorkItemStore for PgStore {
    async fn enqueue_work_item(
        &self,
        item: &NewWorkItem,
        now: DateTime<Utc>,
    ) -> Result<EnqueueOutcome, StoreError> {
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;
        let outcome = enqueue_work_item_tx(&mut tx, item, now).await?;
        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(outcome)
    }

    async fn get_work_item(
        &self,
        auth: &AuthContext,
        id: WorkItemId,
    ) -> Result<WorkItem, StoreError> {
        sqlx::query_as::<_, WorkItemRow>(&format!(
            "SELECT {WORK_ITEM_COLUMNS} FROM work_items WHERE tenant_id = $1 AND id = $2"
        ))
        .bind(auth.tenant_id)
        .bind(id.as_uuid())
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_err)?
        .ok_or(StoreError::WorkItemNotFound(id))?
        .into_domain()
    }

    async fn get_work_item_system(
        &self,
        tenant_id: Uuid,
        id: WorkItemId,
    ) -> Result<Option<WorkItem>, StoreError> {
        sqlx::query_as::<_, WorkItemRow>(&format!(
            "SELECT {WORK_ITEM_COLUMNS} FROM work_items WHERE tenant_id = $1 AND id = $2"
        ))
        .bind(tenant_id)
        .bind(id.as_uuid())
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_err)?
        .map(WorkItemRow::into_domain)
        .transpose()
    }

    async fn list_work_items(
        &self,
        auth: &AuthContext,
        filter: &WorkItemFilter,
    ) -> Result<Vec<WorkItem>, StoreError> {
        let limit = i64::from(filter.limit.clamp(1, MAX_WORK_ITEMS_PAGE));
        let rows = sqlx::query_as::<_, WorkItemRow>(&format!(
            "SELECT {WORK_ITEM_COLUMNS} FROM work_items \
             WHERE tenant_id = $1 \
               AND ($2::text IS NULL OR status = $2) \
               AND ($3::uuid IS NULL OR repository_id = $3) \
               AND ($4::smallint IS NULL OR priority = $4) \
             ORDER BY priority DESC, created_at DESC, id DESC \
             LIMIT $5"
        ))
        .bind(auth.tenant_id)
        .bind(filter.status.as_ref().map(WorkItemStatus::as_str))
        .bind(filter.repository_id.map(|r| r.as_uuid()))
        .bind(filter.priority.map(WorkPriority::as_score))
        .bind(limit)
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        rows.into_iter().map(WorkItemRow::into_domain).collect()
    }

    async fn update_work_item(
        &self,
        auth: &AuthContext,
        id: WorkItemId,
        patch: &WorkItemPatch,
        now: DateTime<Utc>,
    ) -> Result<WorkItem, StoreError> {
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
        .ok_or(StoreError::WorkItemNotFound(id))?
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
        notify_change_tx(
            &mut tx,
            &ChangeEvent::WorkItem {
                tenant_id: auth.tenant_id,
                work_item_id: id,
            },
        )
        .await?;
        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(updated)
    }

    async fn cancel_work_item(
        &self,
        auth: &AuthContext,
        id: WorkItemId,
        now: DateTime<Utc>,
    ) -> Result<WorkItem, StoreError> {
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
        .ok_or(StoreError::WorkItemNotFound(id))?
        .into_domain()?;

        if !current.status.is_cancellable() {
            return Err(StoreError::WorkItemConflict {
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
        if updated.source_kind == WorkSourceKind::GithubIssue
            && updated.external_issue_number.is_some()
        {
            upsert_outbox_tx(&mut tx, auth.tenant_id, id).await?;
        }
        notify_change_tx(
            &mut tx,
            &ChangeEvent::WorkItem {
                tenant_id: auth.tenant_id,
                work_item_id: id,
            },
        )
        .await?;
        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(updated)
    }

    async fn retry_work_item(
        &self,
        auth: &AuthContext,
        id: WorkItemId,
        now: DateTime<Utc>,
    ) -> Result<WorkItem, StoreError> {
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
        .ok_or(StoreError::WorkItemNotFound(id))?
        .into_domain()?;
        if !peeked.status.is_retryable() {
            return Err(StoreError::WorkItemConflict {
                reason: format!(
                    "work item {id} in status `{}` cannot be retried",
                    peeked.status.as_str()
                ),
            });
        }
        check_active_enqueue_preconditions_tx(
            &mut tx,
            peeked.tenant_id,
            peeked.repository_id,
            peeked.workflow_id,
            &peeked.prompt,
            &peeked.verify_command,
            &peeked.limits,
        )
        .await?;

        let current = sqlx::query_as::<_, WorkItemRow>(&format!(
            "SELECT {WORK_ITEM_COLUMNS} FROM work_items \
             WHERE tenant_id = $1 AND id = $2 FOR UPDATE"
        ))
        .bind(auth.tenant_id)
        .bind(id.as_uuid())
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx_err)?
        .ok_or(StoreError::WorkItemNotFound(id))?
        .into_domain()?;

        if !current.status.is_retryable() {
            return Err(StoreError::WorkItemConflict {
                reason: format!(
                    "work item {id} in status `{}` cannot be retried",
                    current.status.as_str()
                ),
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
                 next_dispatch_at = $2, updated_at = $2 \
             WHERE w.tenant_id = $3 AND w.id = $4 \
               AND (w.external_dedup_key IS NULL OR NOT EXISTS ( \
                   SELECT 1 FROM work_items o \
                   WHERE o.tenant_id = w.tenant_id AND o.repository_id = w.repository_id \
                     AND o.external_dedup_key = w.external_dedup_key AND o.id <> w.id \
                     AND o.status IN ('pending_triage', 'triaging', 'queued', 'running', 'waiting_approval') \
               )) \
             RETURNING {WORK_ITEM_COLUMNS}"
        ))
        .bind(target_status.as_str())
        .bind(now)
        .bind(auth.tenant_id)
        .bind(id.as_uuid())
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        let Some(row) = updated else {
            return Err(StoreError::WorkItemConflict {
                reason: "an active work item already exists for the same deduplication key"
                    .to_owned(),
            });
        };
        let item = row.into_domain()?;
        if item.source_kind == WorkSourceKind::GithubIssue && item.external_issue_number.is_some() {
            upsert_outbox_tx(&mut tx, auth.tenant_id, id).await?;
        }
        notify_change_tx(
            &mut tx,
            &ChangeEvent::WorkItem {
                tenant_id: auth.tenant_id,
                work_item_id: id,
            },
        )
        .await?;
        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(item)
    }

    async fn list_dispatch_candidates(
        &self,
        now: DateTime<Utc>,
        limit: u32,
    ) -> Result<Vec<DispatchCandidate>, StoreError> {
        self.list_dispatch_candidates_impl(now, limit).await
    }

    async fn dispatch_work_item(
        &self,
        candidate: &DispatchCandidate,
        base_commit_sha: &CommitSha,
        now: DateTime<Utc>,
    ) -> Result<DispatchOutcome, StoreError> {
        self.dispatch_work_item_impl(candidate, base_commit_sha, now)
            .await
    }

    async fn defer_dispatch_retry(
        &self,
        tenant_id: Uuid,
        id: WorkItemId,
        next_dispatch_at: DateTime<Utc>,
        reason: &str,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        self.defer_dispatch_retry_impl(tenant_id, id, next_dispatch_at, reason, now)
            .await
    }

    async fn fail_dispatch_permanent(
        &self,
        tenant_id: Uuid,
        id: WorkItemId,
        reason: &str,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        self.fail_dispatch_permanent_impl(tenant_id, id, reason, now)
            .await
    }

    async fn cancel_active_by_dedup_key(
        &self,
        tenant_id: Uuid,
        repository_id: RepositoryId,
        external_dedup_key: &str,
        reason: &str,
        now: DateTime<Utc>,
    ) -> Result<u64, StoreError> {
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;
        let ids: Vec<(Uuid, String, Option<i64>)> = sqlx::query_as(
            "UPDATE work_items \
             SET status = 'cancelled', status_detail = $1, updated_at = $2 \
             WHERE tenant_id = $3 AND repository_id = $4 AND external_dedup_key = $5 \
               AND status IN ('pending_triage', 'triaging', 'queued') \
             RETURNING id, source_kind, external_issue_number",
        )
        .bind(reason)
        .bind(now)
        .bind(tenant_id)
        .bind(repository_id.as_uuid())
        .bind(external_dedup_key)
        .fetch_all(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;
        let count = u64::try_from(ids.len()).unwrap_or(u64::MAX);
        for (id, kind, issue_num) in ids {
            let wid = WorkItemId::from_uuid(id);
            if kind == WorkSourceKind::GithubIssue.as_str() && issue_num.is_some() {
                upsert_outbox_tx(&mut tx, tenant_id, wid).await?;
            }
            notify_change_tx(
                &mut tx,
                &ChangeEvent::WorkItem {
                    tenant_id,
                    work_item_id: wid,
                },
            )
            .await?;
        }
        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(count)
    }
}
