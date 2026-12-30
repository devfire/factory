//! Row decoding and transactional helpers shared across work-item persistence.

use chrono::{DateTime, Utc};
use factory_core::error::{IntakeStoreError, SharedStoreError};
use factory_core::ids::{
    IntakeRuleId, IntakeSourceId, RepositoryId, RunId, ScheduleId, WorkItemId, WorkflowId,
};
use factory_core::intake::{
    EnqueueOutcome, MAX_ACTIVE_WORK_ITEMS_PER_TENANT, NewWorkItem, WorkItem, WorkItemCreator,
    WorkItemStatus, WorkPriority, WorkSourceKind, validate_work_item_run_inputs,
};
use factory_core::model::LimitCeiling;
use sqlx::{FromRow, Postgres, Transaction};
use uuid::Uuid;

use crate::db::lock_tenant_tx;
use crate::db::{
    decode_json, encode_json, map_sqlx_err, work_item_status_list_sql, work_item_status_values,
};
use crate::intake::outbox::sync_outbox_tx;
use crate::intake::rules::validate_workflow_ref_tx;
use crate::repositories::lock_repository_tx;

#[derive(FromRow)]
pub(crate) struct WorkItemRow {
    pub(crate) id: Uuid,
    pub(crate) tenant_id: Uuid,
    pub(crate) repository_id: Uuid,
    pub(crate) rule_id: Option<Uuid>,
    pub(crate) schedule_id: Option<Uuid>,
    pub(crate) source_id: Option<Uuid>,
    pub(crate) source_kind: String,
    pub(crate) external_dedup_key: Option<String>,
    pub(crate) external_id: Option<String>,
    pub(crate) external_url: Option<String>,
    pub(crate) external_issue_number: Option<i64>,
    pub(crate) trigger_comment_id: Option<i64>,
    pub(crate) status_comment_id: Option<i64>,
    pub(crate) title: String,
    pub(crate) body: String,
    pub(crate) prompt: String,
    pub(crate) target_ref: String,
    pub(crate) workflow_id: Uuid,
    pub(crate) verify_command_json: serde_json::Value,
    pub(crate) limits_json: serde_json::Value,
    pub(crate) priority: i16,
    pub(crate) status: String,
    pub(crate) triage_required: bool,
    pub(crate) triage_passed: bool,
    pub(crate) status_detail: Option<String>,
    pub(crate) decline_reason: Option<String>,
    pub(crate) triage_result_json: Option<serde_json::Value>,
    pub(crate) creator_kind: String,
    pub(crate) requested_by_user_id: Option<Uuid>,
    pub(crate) requested_by_login: String,
    pub(crate) sod_blocked_user_id: Option<Uuid>,
    pub(crate) run_id: Option<Uuid>,
    pub(crate) dispatch_attempts: i32,
    pub(crate) dispatch_error_count: i32,
    pub(crate) next_dispatch_at: DateTime<Utc>,
    pub(crate) created_at: DateTime<Utc>,
    pub(crate) updated_at: DateTime<Utc>,
}

pub(crate) const WORK_ITEM_COLUMNS: &str = "id, tenant_id, repository_id, rule_id, schedule_id, \
    source_id, source_kind, external_dedup_key, external_id, external_url, external_issue_number, \
    trigger_comment_id, status_comment_id, title, body, prompt, target_ref, workflow_id, \
    verify_command_json, limits_json, priority, status, triage_required, triage_passed, \
    status_detail, decline_reason, triage_result_json, creator_kind, requested_by_user_id, \
    requested_by_login, sod_blocked_user_id, run_id, dispatch_attempts, dispatch_error_count, \
    next_dispatch_at, created_at, updated_at";

impl WorkItemRow {
    pub(crate) fn into_domain(self) -> Result<WorkItem, SharedStoreError> {
        let dec = |msg: String| SharedStoreError::Decode {
            entity: "work_item",
            message: msg,
            source: None,
        };
        let source_kind = WorkSourceKind::parse(&self.source_kind)
            .ok_or_else(|| dec(format!("unknown source_kind {:?}", self.source_kind)))?;
        let status = WorkItemStatus::parse(&self.status)
            .ok_or_else(|| dec(format!("unknown status {:?}", self.status)))?;
        let priority = WorkPriority::from_score(self.priority)
            .ok_or_else(|| dec(format!("unknown priority {}", self.priority)))?;
        let external_issue_number = self
            .external_issue_number
            .map(|n| u64::try_from(n).map_err(|_| dec(format!("negative issue number {n}"))))
            .transpose()?;
        let verify_command: Vec<String> =
            decode_json(self.verify_command_json, "work_item", "verify_command_json")?;
        let limits: LimitCeiling = decode_json(self.limits_json, "work_item", "limits_json")?;
        let creator = match self.creator_kind.as_str() {
            "user" => {
                let user_id = self
                    .requested_by_user_id
                    .ok_or_else(|| dec("creator_kind=user missing requested_by_user_id".into()))?;
                WorkItemCreator::User {
                    user_id,
                    login: self.requested_by_login,
                }
            }
            "system" => WorkItemCreator::System {
                label: self.requested_by_login,
                sod_blocked_user_id: self.sod_blocked_user_id,
            },
            other => return Err(dec(format!("unknown creator_kind {other:?}"))),
        };
        let dispatch_attempts = u32::try_from(self.dispatch_attempts).map_err(|_| {
            dec(format!(
                "negative dispatch_attempts {}",
                self.dispatch_attempts
            ))
        })?;
        let dispatch_error_count = u32::try_from(self.dispatch_error_count).map_err(|_| {
            dec(format!(
                "negative dispatch_error_count {}",
                self.dispatch_error_count
            ))
        })?;
        Ok(WorkItem {
            id: WorkItemId::from_uuid(self.id),
            tenant_id: self.tenant_id,
            repository_id: RepositoryId::from_uuid(self.repository_id),
            rule_id: self.rule_id.map(IntakeRuleId::from_uuid),
            schedule_id: self.schedule_id.map(ScheduleId::from_uuid),
            source_id: self.source_id.map(IntakeSourceId::from_uuid),
            source_kind,
            external_dedup_key: self.external_dedup_key,
            external_id: self.external_id,
            external_url: self.external_url,
            external_issue_number,
            trigger_comment_id: self.trigger_comment_id,
            status_comment_id: self.status_comment_id,
            title: self.title,
            body: self.body,
            prompt: self.prompt,
            target_ref: self.target_ref,
            workflow_id: WorkflowId::from_uuid(self.workflow_id),
            verify_command,
            limits,
            priority,
            status,
            triage_required: self.triage_required,
            triage_passed: self.triage_passed,
            status_detail: self.status_detail,
            decline_reason: self.decline_reason,
            triage_result_json: self.triage_result_json,
            creator,
            run_id: self.run_id.map(RunId::from_uuid),
            dispatch_attempts,
            dispatch_error_count,
            next_dispatch_at: self.next_dispatch_at,
            created_at: self.created_at,
            updated_at: self.updated_at,
        })
    }
}

/// Validates the references for putting a work item into an active state
/// (enqueue and retry): valid run inputs, a live repository share-locked
/// against archiving, and a non-archived workflow. These refusals are
/// errors in their own right and must surface even when the item would
/// otherwise deduplicate or the tenant is at the cap.
async fn validate_active_enqueue_refs_tx(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: Uuid,
    repository_id: RepositoryId,
    workflow_id: WorkflowId,
    prompt: &str,
    verify_command: &[String],
    limits: &LimitCeiling,
) -> Result<(), IntakeStoreError> {
    let _limits = validate_work_item_run_inputs(prompt, verify_command, limits)?;
    // Canonical lock order: repositories FOR SHARE first, preventing a race
    // with repository archiving that would strand a new item in `queued`.
    let _repo = lock_repository_tx(tx, tenant_id, repository_id).await?;
    validate_workflow_ref_tx(tx, tenant_id, workflow_id).await?;
    Ok(())
}

/// Whether the tenant already holds the maximum number of active items.
async fn tenant_at_active_cap_tx(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: Uuid,
) -> Result<bool, IntakeStoreError> {
    // Serialize per-tenant creators so the count below is stable when
    // the caller inserts: without this, concurrent enqueues each count
    // below the cap and all insert, exceeding it.
    lock_tenant_tx(tx, tenant_id).await?;
    let active_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM work_items \
         WHERE tenant_id = $1 AND status = ANY($2)",
    )
    .bind(tenant_id)
    .bind(work_item_status_values(&WorkItemStatus::ACTIVE))
    .fetch_one(&mut **tx)
    .await
    .map_err(map_sqlx_err)?;
    Ok(u64::try_from(active_count).unwrap_or(u64::MAX) >= MAX_ACTIVE_WORK_ITEMS_PER_TENANT)
}

/// Shared preconditions for putting a work item into an active state
/// (enqueue and retry): valid references (see
/// `validate_active_enqueue_refs_tx`) and room under the per-tenant
/// active-item cap. Returns `true` when the tenant is at the cap (the
/// caller decides which refusal that becomes), `false` when there is room.
pub(crate) async fn check_active_enqueue_preconditions_tx(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: Uuid,
    repository_id: RepositoryId,
    workflow_id: WorkflowId,
    prompt: &str,
    verify_command: &[String],
    limits: &LimitCeiling,
) -> Result<bool, IntakeStoreError> {
    validate_active_enqueue_refs_tx(
        tx,
        tenant_id,
        repository_id,
        workflow_id,
        prompt,
        verify_command,
        limits,
    )
    .await?;
    tenant_at_active_cap_tx(tx, tenant_id).await
}

async fn validate_enqueue_refs_tx(
    tx: &mut Transaction<'_, Postgres>,
    item: &NewWorkItem,
) -> Result<(), IntakeStoreError> {
    validate_active_enqueue_refs_tx(
        tx,
        item.tenant_id,
        item.repository_id,
        item.workflow_id,
        &item.prompt,
        &item.verify_command,
        &item.limits,
    )
    .await
}

/// Why the rule or schedule that created an item no longer permits it to
/// run, if it does not. Checked both at dispatch (so a queued item never
/// runs for a dead automation) and at retry (so a human retry is refused
/// with the reason instead of being accepted and failing at dispatch).
pub(crate) async fn inactive_automation_tx(
    tx: &mut Transaction<'_, Postgres>,
    item: &WorkItem,
) -> Result<Option<&'static str>, SharedStoreError> {
    let checks = [
        (
            item.rule_id.map(|id| id.as_uuid()),
            "SELECT EXISTS(SELECT 1 FROM intake_rules \
             WHERE tenant_id = $1 AND id = $2 AND enabled = true AND archived_at IS NULL)",
            "intake rule was disabled or archived before dispatch",
        ),
        (
            item.schedule_id.map(|id| id.as_uuid()),
            "SELECT EXISTS(SELECT 1 FROM schedules \
             WHERE tenant_id = $1 AND id = $2 AND enabled = true AND archived_at IS NULL)",
            "schedule was disabled or deleted before dispatch",
        ),
    ];
    for (id, query, reason) in checks {
        let Some(id) = id else {
            continue;
        };
        let active: bool = sqlx::query_scalar(query)
            .bind(item.tenant_id)
            .bind(id)
            .fetch_one(&mut **tx)
            .await
            .map_err(map_sqlx_err)?;
        if !active {
            return Ok(Some(reason));
        }
    }
    Ok(None)
}

/// Inserts a work item inside `tx` using `ON CONFLICT DO NOTHING` on the active
/// dedup partial unique index so a duplicate never aborts the caller's tx.
pub(crate) async fn enqueue_work_item_tx(
    tx: &mut Transaction<'_, Postgres>,
    item: &NewWorkItem,
    now: DateTime<Utc>,
) -> Result<EnqueueOutcome, IntakeStoreError> {
    // Reference refusals (archived workflow/repository, invalid inputs)
    // are errors in their own right and surface first; only then may a
    // redelivered trigger deduplicate, which in turn precedes the cap so
    // a redelivery at the cap still deduplicates (#317.7).
    validate_enqueue_refs_tx(tx, item).await?;
    if let Some(dedup_key) = item.external_dedup_key.as_deref()
        && let Some(existing_id) =
            find_active_dedup_id_tx(tx, item.tenant_id, item.repository_id, dedup_key).await?
    {
        return Ok(EnqueueOutcome::Deduplicated(existing_id));
    }
    if tenant_at_active_cap_tx(tx, item.tenant_id).await? {
        return Ok(EnqueueOutcome::BacklogFull);
    }

    let issue_num_i64 = item
        .external_issue_number
        .map(|n| {
            i64::try_from(n).map_err(|_| IntakeStoreError::InvalidIntakeRequest {
                reason: format!("external_issue_number {n} out of range"),
            })
        })
        .transpose()?;
    let verify_json = encode_json(&item.verify_command)?;
    let limits_json = encode_json(&item.limits)?;

    for _ in 0..2 {
        let id = WorkItemId::new();
        let inserted = sqlx::query_as::<_, WorkItemRow>(&format!(
            "INSERT INTO work_items ( \
                id, tenant_id, repository_id, rule_id, schedule_id, source_id, source_kind, \
                external_dedup_key, external_id, external_url, external_issue_number, \
                trigger_comment_id, status_comment_id, title, body, prompt, target_ref, \
                workflow_id, verify_command_json, limits_json, priority, status, \
                triage_required, triage_passed, creator_kind, requested_by_user_id, \
                requested_by_login, sod_blocked_user_id, dispatch_attempts, \
                dispatch_error_count, next_dispatch_at, created_at, updated_at \
             ) VALUES ( \
                $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, NULL, $13, $14, $15, $16, \
                $17, $18, $19, $20, $21, $22, false, $23, $24, $25, $26, 0, 0, $27, $27, $27 \
             ) \
             ON CONFLICT (tenant_id, repository_id, external_dedup_key) \
             WHERE external_dedup_key IS NOT NULL \
               AND status IN {active_status_sql} \
             DO NOTHING \
             RETURNING {WORK_ITEM_COLUMNS}",
            active_status_sql = work_item_status_list_sql(&WorkItemStatus::ACTIVE),
        ))
        .bind(id.as_uuid())
        .bind(item.tenant_id)
        .bind(item.repository_id.as_uuid())
        .bind(item.rule_id.map(|r| r.as_uuid()))
        .bind(item.schedule_id.map(|s| s.as_uuid()))
        .bind(item.source_id.map(|s| s.as_uuid()))
        .bind(item.source_kind.as_str())
        .bind(item.external_dedup_key.as_deref())
        .bind(item.external_id.as_deref())
        .bind(item.external_url.as_deref())
        .bind(issue_num_i64)
        .bind(item.trigger_comment_id)
        .bind(&item.title)
        .bind(&item.body)
        .bind(&item.prompt)
        .bind(&item.target_ref)
        .bind(item.workflow_id.as_uuid())
        .bind(&verify_json)
        .bind(&limits_json)
        .bind(item.priority.as_score())
        .bind(item.initial_status.as_str())
        .bind(item.triage_required)
        .bind(item.creator.kind_str())
        .bind(item.creator.user_id())
        .bind(item.creator.login())
        .bind(item.creator.sod_blocked_user_id())
        .bind(now)
        .fetch_optional(&mut **tx)
        .await
        .map_err(map_sqlx_err)?;

        if let Some(row) = inserted {
            let created = row.into_domain()?;
            sync_outbox_tx(
                tx,
                created.tenant_id,
                created.id,
                &created.source_kind,
                created.external_issue_number,
            )
            .await?;
            return Ok(EnqueueOutcome::Enqueued(Box::new(created)));
        }

        if let Some(dedup_key) = item.external_dedup_key.as_deref()
            && let Some(existing_id) =
                find_active_dedup_id_tx(tx, item.tenant_id, item.repository_id, dedup_key).await?
        {
            return Ok(EnqueueOutcome::Deduplicated(existing_id));
        }
    }
    Err(IntakeStoreError::WorkItemConflict {
        reason: "concurrent work item deduplication conflict".to_owned(),
    })
}

async fn find_active_dedup_id_tx(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: Uuid,
    repository_id: RepositoryId,
    dedup_key: &str,
) -> Result<Option<WorkItemId>, SharedStoreError> {
    let existing: Option<Uuid> = sqlx::query_scalar(
        "SELECT id FROM work_items \
         WHERE tenant_id = $1 AND repository_id = $2 AND external_dedup_key = $3 \
           AND status = ANY($4)",
    )
    .bind(tenant_id)
    .bind(repository_id.as_uuid())
    .bind(dedup_key)
    .bind(work_item_status_values(&WorkItemStatus::ACTIVE))
    .fetch_optional(&mut **tx)
    .await
    .map_err(map_sqlx_err)?;
    Ok(existing.map(WorkItemId::from_uuid))
}

/// Queues the status-reporter outbox row (for GitHub-issue items) for every
/// item cancelled in the caller's transaction, so the
/// source issue stops showing a stale status. Cancelled rows are the
/// `(id, source_kind, external_issue_number)` tuples from the cancelling UPDATE.
pub(crate) async fn notify_cancelled_tx(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: Uuid,
    cancelled: &[(Uuid, String, Option<i64>)],
) -> Result<(), SharedStoreError> {
    for (id, source_kind, issue_number) in cancelled {
        let work_item_id = WorkItemId::from_uuid(*id);
        let Some(kind) = WorkSourceKind::parse(source_kind) else {
            continue;
        };
        let issue_number = issue_number.and_then(|n| u64::try_from(n).ok());
        sync_outbox_tx(tx, tenant_id, work_item_id, &kind, issue_number).await?;
    }
    Ok(())
}

pub(crate) async fn cancel_pending_for_repository_tx(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: Uuid,
    repository_id: RepositoryId,
    reason: &str,
    now: DateTime<Utc>,
) -> Result<(), SharedStoreError> {
    let cancelled: Vec<(Uuid, String, Option<i64>)> = sqlx::query_as(
        "UPDATE work_items \
         SET status = 'cancelled', status_detail = $1, updated_at = $2 \
         WHERE tenant_id = $3 AND repository_id = $4 \
           AND status = ANY($5) \
         RETURNING id, source_kind, external_issue_number",
    )
    .bind(reason)
    .bind(now)
    .bind(tenant_id)
    .bind(repository_id.as_uuid())
    .bind(work_item_status_values(&WorkItemStatus::CANCELLABLE))
    .fetch_all(&mut **tx)
    .await
    .map_err(map_sqlx_err)?;
    notify_cancelled_tx(tx, tenant_id, &cancelled).await
}

pub(crate) async fn cancel_pending_for_connection_tx(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: Uuid,
    connection_id: Uuid,
    reason: &str,
    now: DateTime<Utc>,
) -> Result<(), SharedStoreError> {
    let cancelled: Vec<(Uuid, String, Option<i64>)> = sqlx::query_as(
        "UPDATE work_items w \
         SET status = 'cancelled', status_detail = $1, updated_at = $2 \
         FROM repositories r \
         WHERE w.tenant_id = $3 AND r.tenant_id = w.tenant_id AND r.id = w.repository_id \
           AND r.connection_id = $4 \
           AND w.status = ANY($5) \
         RETURNING w.id, w.source_kind, w.external_issue_number",
    )
    .bind(reason)
    .bind(now)
    .bind(tenant_id)
    .bind(connection_id)
    .bind(work_item_status_values(&WorkItemStatus::CANCELLABLE))
    .fetch_all(&mut **tx)
    .await
    .map_err(map_sqlx_err)?;
    notify_cancelled_tx(tx, tenant_id, &cancelled).await
}
