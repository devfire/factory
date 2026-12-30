//! PostgreSQL implementation of [`WebhookDeliveryStore`] (issue #146 Phase 2):
//! single-transaction delivery deduplication (`delivery_id` + `body_sha256`,
//! re-evaluating prior `ignored_*` rows in place), GitHub sender identity
//! lookup, and status-reporter rendering context.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use factory_core::error::{IntakeStoreError, SharedStoreError};
use factory_core::forge::RepositoryGrant;
use factory_core::identity::{AuthContext, TenantRole};
use factory_core::ids::{IntakeRuleId, RepositoryId, WorkItemId};
use factory_core::intake::{
    EnqueueOutcome, NewWorkItem, OutboxRenderContext, WebhookDeliveryRecord, WebhookDeliveryStore,
    WebhookIngestOutcome, WebhookOutcome, WebhookRepoTarget, WorkItemStatus,
};
use sqlx::{FromRow, Postgres, Transaction};
use uuid::Uuid;

use crate::PgStore;
use crate::db::{map_sqlx_err, work_item_status_values};
use crate::intake::work_item_rows::{
    WORK_ITEM_COLUMNS, WorkItemRow, enqueue_work_item_tx, notify_cancelled_tx,
};

#[derive(FromRow)]
struct RepoTargetRow {
    tenant_id: Uuid,
    repository_id: Uuid,
    host: String,
    installation_id: i64,
    forge_repository_id: i64,
    owner: String,
    name: String,
    environment_json: serde_json::Value,
    limits_json: serde_json::Value,
    run_access: String,
    workflow_policy: String,
    max_concurrent_runs: i32,
    run_users: Vec<Uuid>,
}

#[derive(FromRow)]
struct SenderAuthRow {
    user_id: Uuid,
    tenant_id: Uuid,
    tenant_slug: String,
    role: String,
    external_login: String,
}

#[derive(FromRow)]
struct ExistingDeliveryRow {
    delivery_id: String,
    outcome: String,
}

#[derive(FromRow)]
struct OutboxRepoRunRow {
    host: String,
    installation_id: i64,
    forge_repository_id: i64,
    owner: String,
    name: String,
    change_request_url: Option<String>,
}

enum DeliverySlot {
    /// Previously processed as `accepted`, `deduplicated`, or `cancelled_queued`.
    Duplicate,
    /// Updated an existing `ignored_*` row in place; proceed to execute side effects.
    ReevaluateExisting { existing_delivery_id: String },
    /// Fresh delivery; caller will insert `webhook_deliveries` before commit.
    Fresh,
}

async fn check_delivery_slot_tx(
    tx: &mut Transaction<'_, Postgres>,
    delivery: &WebhookDeliveryRecord,
) -> Result<DeliverySlot, SharedStoreError> {
    // Lock any existing row matching EITHER `(source_scope, delivery_id)` OR
    // `(source_scope, body_sha256)` so both unique indexes are inspected cleanly
    // without causing a 23505 error that would abort the transaction.
    let rows = sqlx::query_as::<_, ExistingDeliveryRow>(
        "SELECT delivery_id, outcome FROM webhook_deliveries \
         WHERE source_scope = $1 \
           AND (delivery_id = $2 OR body_sha256 = $3) \
         ORDER BY delivery_id ASC \
         FOR UPDATE",
    )
    .bind(&delivery.source_scope)
    .bind(&delivery.delivery_id)
    .bind(&delivery.body_sha256)
    .fetch_all(&mut **tx)
    .await
    .map_err(map_sqlx_err)?;

    if rows.is_empty() {
        return Ok(DeliverySlot::Fresh);
    }
    for row in &rows {
        let parsed =
            WebhookOutcome::parse(&row.outcome).ok_or_else(|| SharedStoreError::Decode {
                entity: "webhook_delivery.outcome",
                message: format!("unknown outcome `{}`", row.outcome),
                source: None,
            })?;
        if !parsed.is_retryable_ignore() {
            return Ok(DeliverySlot::Duplicate);
        }
    }
    // Every matching row was a retryable `ignored_*`. Keep the first row so we
    // can update it in place (and drop a second row if both delivery_id and
    // body_sha256 matched distinct prior ignored rows).
    let Some(first) = rows.first() else {
        return Ok(DeliverySlot::Fresh);
    };
    if rows.len() > 1 {
        for extra in rows.iter().skip(1) {
            sqlx::query(
                "DELETE FROM webhook_deliveries WHERE source_scope = $1 AND delivery_id = $2",
            )
            .bind(&delivery.source_scope)
            .bind(&extra.delivery_id)
            .execute(&mut **tx)
            .await
            .map_err(map_sqlx_err)?;
        }
    }
    Ok(DeliverySlot::ReevaluateExisting {
        existing_delivery_id: first.delivery_id.clone(),
    })
}

async fn write_delivery_tx(
    tx: &mut Transaction<'_, Postgres>,
    slot: DeliverySlot,
    delivery: &WebhookDeliveryRecord,
    final_outcome: WebhookOutcome,
    work_item_id: Option<WorkItemId>,
    now: DateTime<Utc>,
) -> Result<bool, SharedStoreError> {
    match slot {
        DeliverySlot::Duplicate => Ok(false),
        DeliverySlot::ReevaluateExisting {
            existing_delivery_id,
        } => {
            sqlx::query(
                "UPDATE webhook_deliveries \
                 SET delivery_id = $1, body_sha256 = $2, event_type = $3, \
                     outcome = $4, tenant_id = $5, work_item_id = $6, received_at = $7 \
                 WHERE source_scope = $8 AND delivery_id = $9",
            )
            .bind(&delivery.delivery_id)
            .bind(&delivery.body_sha256)
            .bind(&delivery.event_type)
            .bind(final_outcome.as_str())
            .bind(delivery.tenant_id)
            .bind(work_item_id.map(|id| id.as_uuid()))
            .bind(now)
            .bind(&delivery.source_scope)
            .bind(existing_delivery_id)
            .execute(&mut **tx)
            .await
            .map_err(map_sqlx_err)?;
            Ok(true)
        }
        DeliverySlot::Fresh => {
            let res = sqlx::query(
                "INSERT INTO webhook_deliveries ( \
                    source_scope, delivery_id, body_sha256, event_type, \
                    outcome, tenant_id, work_item_id, received_at \
                 ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8) \
                 ON CONFLICT DO NOTHING",
            )
            .bind(&delivery.source_scope)
            .bind(&delivery.delivery_id)
            .bind(&delivery.body_sha256)
            .bind(&delivery.event_type)
            .bind(final_outcome.as_str())
            .bind(delivery.tenant_id)
            .bind(work_item_id.map(|id| id.as_uuid()))
            .bind(now)
            .execute(&mut **tx)
            .await
            .map_err(map_sqlx_err)?;
            Ok(res.rows_affected() == 1)
        }
    }
}

#[async_trait]
impl WebhookDeliveryStore for PgStore {
    async fn find_repository_by_forge_ids(
        &self,
        installation_id: i64,
        forge_repository_id: i64,
    ) -> Result<Option<WebhookRepoTarget>, IntakeStoreError> {
        let row = sqlx::query_as::<_, RepoTargetRow>(
            "SELECT r.tenant_id, r.id AS repository_id, c.host, c.installation_id, \
                    r.forge_repository_id, r.owner, r.name, \
                    r.environment_json, r.limits_json, r.run_access, r.workflow_policy, \
                    r.max_concurrent_runs, \
                    COALESCE((SELECT array_agg(u.user_id ORDER BY u.user_id) \
                              FROM repository_run_users u \
                              WHERE u.tenant_id = r.tenant_id AND u.repository_id = r.id), \
                             ARRAY[]::uuid[]) AS run_users \
             FROM repositories r \
             JOIN forge_connections c ON c.id = r.connection_id AND c.tenant_id = r.tenant_id \
             WHERE c.installation_id = $1 \
               AND r.forge_repository_id = $2 \
               AND r.archived_at IS NULL \
               AND c.disconnected_at IS NULL \
             LIMIT 1",
        )
        .bind(installation_id)
        .bind(forge_repository_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_err)?;

        let Some(row) = row else {
            return Ok(None);
        };
        let settings = crate::repositories::decode_repository_settings(
            row.environment_json,
            row.limits_json,
            &row.run_access,
            row.run_users,
            &row.workflow_policy,
            row.max_concurrent_runs,
        )?;
        let run_access = settings.run_access.clone();
        Ok(Some(WebhookRepoTarget {
            tenant_id: row.tenant_id,
            repository_id: RepositoryId::from_uuid(row.repository_id),
            host: row.host,
            installation_id: row.installation_id,
            forge_repository_id: row.forge_repository_id,
            owner: row.owner,
            name: row.name,
            run_access,
            settings,
        }))
    }

    async fn resolve_github_sender_auth(
        &self,
        tenant_id: Uuid,
        github_user_id: i64,
    ) -> Result<Option<AuthContext>, IntakeStoreError> {
        let row = sqlx::query_as::<_, SenderAuthRow>(
            "SELECT i.user_id, tm.tenant_id, t.slug AS tenant_slug, tm.role, i.external_login \
             FROM identities i \
             JOIN tenant_memberships tm ON tm.user_id = i.user_id AND tm.tenant_id = $1 \
             JOIN tenants t ON t.id = tm.tenant_id \
             LEFT JOIN local_credentials lc ON lc.user_id = i.user_id \
             WHERE i.provider = 'github' \
               AND i.external_subject = $2 \
               AND lc.disabled_at IS NULL \
             LIMIT 1",
        )
        .bind(tenant_id)
        .bind(github_user_id.to_string())
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_err)?;

        let Some(row) = row else {
            return Ok(None);
        };
        let role = TenantRole::parse(&row.role).ok_or_else(|| SharedStoreError::Decode {
            entity: "tenant_membership.role",
            message: format!("unknown role `{}`", row.role),
            source: None,
        })?;
        Ok(Some(AuthContext {
            user_id: row.user_id,
            tenant_id: row.tenant_id,
            tenant_slug: row.tenant_slug,
            role,
            login: row.external_login,
        }))
    }

    async fn record_webhook_and_enqueue(
        &self,
        delivery: &WebhookDeliveryRecord,
        work_item: Option<&NewWorkItem>,
        now: DateTime<Utc>,
    ) -> Result<WebhookIngestOutcome, IntakeStoreError> {
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;
        let slot = check_delivery_slot_tx(&mut tx, delivery).await?;
        if matches!(slot, DeliverySlot::Duplicate) {
            tx.rollback().await.map_err(map_sqlx_err)?;
            return Ok(WebhookIngestOutcome::DuplicateDelivery);
        }

        if let Some(item) = work_item {
            // Write the delivery row first (inside the same transaction) so any
            // concurrent duplicate insert racing on `Fresh` returns cleanly
            // before touching `work_items`.
            let inserted =
                write_delivery_tx(&mut tx, slot, delivery, WebhookOutcome::Accepted, None, now)
                    .await?;
            if !inserted {
                tx.rollback().await.map_err(map_sqlx_err)?;
                return Ok(WebhookIngestOutcome::DuplicateDelivery);
            }
            // A refusal that leaves the delivery recorded (#317.7):
            // an archived or missing workflow, or repository, is recorded
            // as an ignored outcome (answered 200), never left unrecorded
            // with the transaction rolled back.
            let enqueue = match enqueue_work_item_tx(&mut tx, item, now).await {
                Ok(outcome) => outcome,
                Err(
                    refusal @ (IntakeStoreError::WorkflowArchived(_)
                    | IntakeStoreError::WorkflowNotFound(_)
                    | IntakeStoreError::RepositoryNotFound(_)),
                ) => {
                    let recorded = if matches!(refusal, IntakeStoreError::RepositoryNotFound(_)) {
                        WebhookOutcome::IgnoredUnregistered
                    } else {
                        WebhookOutcome::IgnoredWorkflowArchived
                    };
                    sqlx::query(
                        "UPDATE webhook_deliveries SET outcome = $1, work_item_id = NULL \
                         WHERE source_scope = $2 AND delivery_id = $3",
                    )
                    .bind(recorded.as_str())
                    .bind(&delivery.source_scope)
                    .bind(&delivery.delivery_id)
                    .execute(&mut *tx)
                    .await
                    .map_err(map_sqlx_err)?;
                    tx.commit().await.map_err(map_sqlx_err)?;
                    return Ok(WebhookIngestOutcome::Ignored(recorded));
                }
                Err(other) => return Err(other),
            };
            // At the cap nothing is recorded (the delivery row is rolled
            // back) so the caller can answer 503; the operator redelivers
            // manually (GitHub does not auto-redeliver, #458).
            let (final_outcome, wi_id, result) = match enqueue {
                EnqueueOutcome::Enqueued(created) => (
                    WebhookOutcome::Accepted,
                    created.id,
                    WebhookIngestOutcome::Accepted {
                        work_item_id: created.id,
                    },
                ),
                EnqueueOutcome::Deduplicated(existing_id) => (
                    WebhookOutcome::Deduplicated,
                    existing_id,
                    WebhookIngestOutcome::Deduplicated {
                        work_item_id: existing_id,
                    },
                ),
                EnqueueOutcome::BacklogFull => {
                    tx.rollback().await.map_err(map_sqlx_err)?;
                    return Ok(WebhookIngestOutcome::BacklogFull);
                }
            };
            sqlx::query(
                "UPDATE webhook_deliveries SET outcome = $1, work_item_id = $2 \
                 WHERE source_scope = $3 AND delivery_id = $4",
            )
            .bind(final_outcome.as_str())
            .bind(wi_id.as_uuid())
            .bind(&delivery.source_scope)
            .bind(&delivery.delivery_id)
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx_err)?;
            tx.commit().await.map_err(map_sqlx_err)?;
            return Ok(result);
        }

        let inserted =
            write_delivery_tx(&mut tx, slot, delivery, delivery.outcome, None, now).await?;
        if !inserted {
            tx.rollback().await.map_err(map_sqlx_err)?;
            return Ok(WebhookIngestOutcome::DuplicateDelivery);
        }
        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(WebhookIngestOutcome::Ignored(delivery.outcome))
    }

    async fn record_webhook_and_cancel(
        &self,
        delivery: &WebhookDeliveryRecord,
        tenant_id: Uuid,
        repository_id: RepositoryId,
        dedup_key: &str,
        reason: &str,
        rule_ids: Option<&[IntakeRuleId]>,
        now: DateTime<Utc>,
    ) -> Result<WebhookIngestOutcome, IntakeStoreError> {
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;
        let slot = check_delivery_slot_tx(&mut tx, delivery).await?;
        if matches!(slot, DeliverySlot::Duplicate) {
            tx.rollback().await.map_err(map_sqlx_err)?;
            return Ok(WebhookIngestOutcome::DuplicateDelivery);
        }
        let cancelled_ids: Vec<(Uuid, String, Option<i64>)> = sqlx::query_as(
            "UPDATE work_items \
             SET status = 'cancelled', status_detail = $1, updated_at = $2 \
             WHERE tenant_id = $3 \
               AND repository_id = $4 \
               AND external_dedup_key = $5 \
               AND ($6::uuid[] IS NULL OR rule_id = ANY($6)) \
               AND status = ANY($7) \
             RETURNING id, source_kind, external_issue_number",
        )
        .bind(reason)
        .bind(now)
        .bind(tenant_id)
        .bind(repository_id.as_uuid())
        .bind(dedup_key)
        .bind(rule_ids.map(|ids| ids.iter().map(IntakeRuleId::as_uuid).collect::<Vec<_>>()))
        .bind(work_item_status_values(&WorkItemStatus::CANCELLABLE))
        .fetch_all(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        notify_cancelled_tx(&mut tx, tenant_id, &cancelled_ids).await?;
        let count = u64::try_from(cancelled_ids.len()).unwrap_or(0);
        let first_id = cancelled_ids
            .first()
            .map(|(id, _, _)| WorkItemId::from_uuid(*id));
        let final_outcome = if count > 0 {
            WebhookOutcome::CancelledQueued
        } else {
            WebhookOutcome::IgnoredUnmatched
        };
        let inserted =
            write_delivery_tx(&mut tx, slot, delivery, final_outcome, first_id, now).await?;
        if !inserted {
            tx.rollback().await.map_err(map_sqlx_err)?;
            return Ok(WebhookIngestOutcome::DuplicateDelivery);
        }
        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(if count > 0 {
            WebhookIngestOutcome::CancelledQueued { count }
        } else {
            WebhookIngestOutcome::Ignored(WebhookOutcome::IgnoredUnmatched)
        })
    }

    async fn load_outbox_render_context(
        &self,
        tenant_id: Uuid,
        work_item_id: WorkItemId,
    ) -> Result<Option<OutboxRenderContext>, IntakeStoreError> {
        let item_row = sqlx::query_as::<_, WorkItemRow>(&format!(
            "SELECT {WORK_ITEM_COLUMNS} FROM work_items WHERE tenant_id = $1 AND id = $2"
        ))
        .bind(tenant_id)
        .bind(work_item_id.as_uuid())
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        let Some(item_row) = item_row else {
            return Ok(None);
        };
        let work_item = item_row.into_domain()?;

        let meta = sqlx::query_as::<_, OutboxRepoRunRow>(
            "SELECT c.host, c.installation_id, r.forge_repository_id, r.owner, r.name, \
                    wr.change_request_url \
             FROM repositories r \
             JOIN forge_connections c ON c.id = r.connection_id AND c.tenant_id = r.tenant_id \
             LEFT JOIN workflow_runs wr ON wr.id = $3 AND wr.tenant_id = $1 \
             WHERE r.tenant_id = $1 AND r.id = $2",
        )
        .bind(tenant_id)
        .bind(work_item.repository_id.as_uuid())
        .bind(work_item.run_id.map(|id| id.as_uuid()))
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        let Some(meta) = meta else {
            return Ok(None);
        };
        Ok(Some(OutboxRenderContext {
            work_item,
            grant: RepositoryGrant {
                host: meta.host,
                installation_id: meta.installation_id,
                forge_repository_id: meta.forge_repository_id,
                owner: meta.owner,
                name: meta.name,
            },
            change_request_url: meta.change_request_url,
        }))
    }
}
