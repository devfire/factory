//! Fires one due schedule per transaction, so a broken schedule never rolls
//! back a healthy one. Canonical lock order: `repositories (FOR SHARE)` ->
//! `schedules (FOR UPDATE SKIP LOCKED)` -> `work_items`.

use chrono::{DateTime, TimeDelta, Utc};
use factory_core::error::IntakeStoreError;
use factory_core::intake::{
    CronSchedule, DueSchedule, EnqueueOutcome, FireOutcome, MAX_CONSECUTIVE_SCHEDULE_FAILURES,
    MisfirePolicy, NewWorkItem, OverlapPolicy, SCHEDULE_MISFIRE_GRACE, Schedule, WorkItemCreator,
    WorkItemStatus, WorkSourceKind,
};
use factory_core::text::truncate_bytes;
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use crate::PgStore;
use crate::db::map_sqlx_err;
use crate::intake::schedule_rows::{SCHEDULE_COLUMNS, ScheduleRow};
use crate::intake::work_item_rows::enqueue_work_item_tx;
use crate::repositories::lock_repository_tx;

const MAX_LAST_ERROR_BYTES: usize = 512;

fn work_item_for(schedule: &Schedule) -> NewWorkItem {
    let spec = &schedule.spec;
    NewWorkItem {
        tenant_id: schedule.tenant_id,
        repository_id: spec.repository_id,
        rule_id: None,
        schedule_id: Some(schedule.id),
        source_id: None,
        source_kind: WorkSourceKind::Schedule,
        // The active-dedup index is what makes `Skip` hold under concurrency.
        external_dedup_key: match spec.overlap_policy {
            OverlapPolicy::Skip => Some(format!("schedule:{}", schedule.id)),
            OverlapPolicy::Queue => None,
        },
        external_id: None,
        external_url: None,
        external_issue_number: None,
        trigger_comment_id: None,
        title: format!("Scheduled: {}", spec.name),
        body: String::new(),
        prompt: spec.prompt.clone(),
        target_ref: spec.target_ref.clone(),
        workflow_id: spec.workflow_id,
        verify_command: spec.verify_command.clone(),
        limits: spec.limits.clone(),
        priority: spec.priority,
        initial_status: WorkItemStatus::Queued,
        triage_required: false,
        creator: WorkItemCreator::System {
            label: format!("schedule:{}", spec.name),
            sod_blocked_user_id: schedule.sod_blocked_user_id(),
        },
    }
}

async fn enqueue_and_record_firing_tx(
    tx: &mut Transaction<'_, Postgres>,
    schedule: &Schedule,
    scheduled_for: DateTime<Utc>,
    now: DateTime<Utc>,
) -> Result<(FireOutcome, Option<Uuid>), IntakeStoreError> {
    let (outcome, label, work_item_id) =
        match enqueue_work_item_tx(tx, &work_item_for(schedule), now).await? {
            EnqueueOutcome::Enqueued(item) => {
                let id = item.id;
                (FireOutcome::Enqueued(id), "enqueued", Some(id.as_uuid()))
            }
            EnqueueOutcome::Deduplicated(_) => {
                (FireOutcome::SkippedOverlap, "skipped_overlap", None)
            }
            EnqueueOutcome::BacklogFull => {
                return Err(IntakeStoreError::WorkItemConflict {
                    reason: "tenant reached max active work items".to_owned(),
                });
            }
        };
    sqlx::query(
        "UPDATE schedule_firings SET work_item_id = $1, outcome = $2 \
         WHERE schedule_id = $3 AND scheduled_for = $4",
    )
    .bind(work_item_id)
    .bind(label)
    .bind(schedule.id.as_uuid())
    .bind(scheduled_for)
    .execute(&mut **tx)
    .await
    .map_err(map_sqlx_err)?;
    Ok((outcome, work_item_id))
}

impl PgStore {
    pub(super) async fn fire_schedule_inner(
        &self,
        due: &DueSchedule,
        now: DateTime<Utc>,
    ) -> Result<FireOutcome, IntakeStoreError> {
        match self.try_fire(due, now).await {
            Err(err) if !err.is_transient() => self.record_fire_failure(due, &err, now).await,
            other => other,
        }
    }

    async fn try_fire(
        &self,
        due: &DueSchedule,
        now: DateTime<Utc>,
    ) -> Result<FireOutcome, IntakeStoreError> {
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;
        lock_repository_tx(&mut tx, due.tenant_id, due.repository_id).await?;
        let row = sqlx::query_as::<_, ScheduleRow>(&format!(
            "SELECT {SCHEDULE_COLUMNS} FROM schedules \
             WHERE tenant_id = $1 AND id = $2 AND next_fire_at = $3 \
               AND (retry_at IS NULL OR retry_at <= $4) \
               AND enabled = true AND archived_at IS NULL \
             FOR UPDATE SKIP LOCKED"
        ))
        .bind(due.tenant_id)
        .bind(due.schedule_id.as_uuid())
        .bind(due.scheduled_for)
        .bind(now)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;
        let Some(row) = row else {
            return Ok(FireOutcome::NotDue);
        };
        let schedule = row.into_domain()?;
        let next = CronSchedule::parse(&schedule.spec.cron_expr)
            .ok()
            .and_then(|cron| cron.next_after(now.max(due.scheduled_for)))
            .ok_or_else(|| IntakeStoreError::InvalidIntakeRequest {
                reason: "stored cron expression never fires".to_owned(),
            })?;

        let lateness = now.signed_duration_since(due.scheduled_for);
        // Only a first attempt can misfire: a retry scheduled by
        // record_fire_failure is late because of Factory's own backoff,
        // not downtime, and must keep counting toward disabling (#318).
        let misfired = match schedule.spec.misfire_policy {
            MisfirePolicy::FireOnce => false,
            MisfirePolicy::Skip => schedule.retry_at.is_none() && lateness > SCHEDULE_MISFIRE_GRACE,
        };
        // Claim the database-level double-fire guard before enqueueing so an
        // already-handled occurrence can never commit a duplicate work item
        // (#377). If enqueueing fails, dropping `tx` rolls the claim back.
        let initial_label = if misfired {
            "skipped_misfire"
        } else {
            "enqueued"
        };
        let claimed = sqlx::query(
            "INSERT INTO schedule_firings \
                (schedule_id, scheduled_for, tenant_id, work_item_id, outcome, fired_at) \
             VALUES ($1, $2, $3, NULL, $4, $5) ON CONFLICT DO NOTHING",
        )
        .bind(schedule.id.as_uuid())
        .bind(due.scheduled_for)
        .bind(schedule.tenant_id)
        .bind(initial_label)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;
        if claimed.rows_affected() == 0 {
            // Already handled by another firing row: still advance past the
            // handled occurrence so the schedule cannot stall on it forever
            // (#318), without having enqueued a second work item (#377).
            sqlx::query(
                "UPDATE schedules SET next_fire_at = $1, retry_at = NULL, updated_at = $2 \
                 WHERE tenant_id = $3 AND id = $4",
            )
            .bind(next)
            .bind(now)
            .bind(schedule.tenant_id)
            .bind(schedule.id.as_uuid())
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx_err)?;
            tx.commit().await.map_err(map_sqlx_err)?;
            return Ok(FireOutcome::NotDue);
        }

        // try_fire can only produce these three outcomes; NotDue/Failed are
        // decided by the caller, so the firing label is built here directly
        // instead of mapping impossible outcomes onto skipped_overlap.
        let (outcome, work_item_id) = if misfired {
            (FireOutcome::SkippedMisfire, None)
        } else {
            enqueue_and_record_firing_tx(&mut tx, &schedule, due.scheduled_for, now).await?
        };
        sqlx::query(
            "UPDATE schedules SET next_fire_at = $1, retry_at = NULL, \
                last_fired_at = CASE WHEN $2 THEN $3 ELSE last_fired_at END, \
                consecutive_failures = 0, last_error = NULL, updated_at = $3 \
             WHERE tenant_id = $4 AND id = $5",
        )
        .bind(next)
        .bind(work_item_id.is_some())
        .bind(now)
        .bind(schedule.tenant_id)
        .bind(schedule.id.as_uuid())
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;
        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(outcome)
    }

    /// Backs a broken schedule off and disables it after repeated failures.
    /// Guarded on the observed occurrence so replicas count a failure once.
    /// A full tenant backlog backs off without counting toward disabling.
    /// The due occurrence stays in `next_fire_at` and is retried at
    /// `retry_at` (issue #255); it is given up — recording a `failed`
    /// firing — once the backoff would pass the next cron occurrence or
    /// the consecutive-failure limit disables the schedule.
    async fn record_fire_failure(
        &self,
        due: &DueSchedule,
        err: &IntakeStoreError,
        now: DateTime<Utc>,
    ) -> Result<FireOutcome, IntakeStoreError> {
        let counts = !matches!(err, IntakeStoreError::WorkItemConflict { .. });
        let current: Option<(String, i32)> = sqlx::query_as(
            "SELECT cron_expr, consecutive_failures FROM schedules WHERE tenant_id = $1 AND id = $2",
        )
        .bind(due.tenant_id)
        .bind(due.schedule_id.as_uuid())
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        let Some((cron_expr, failures)) = current else {
            return Ok(FireOutcome::NotDue);
        };
        // 2, 4, 8, ... minutes, then the next cron occurrence after that.
        let delay = TimeDelta::minutes(1 << (u32::try_from(failures).unwrap_or(0).min(8) + 1));
        let retry_at = now.checked_add_signed(delay).unwrap_or(now);
        let next_occurrence = CronSchedule::parse(&cron_expr)
            .ok()
            .and_then(|cron| cron.next_after(due.scheduled_for));
        let limit = i64::from(MAX_CONSECUTIVE_SCHEDULE_FAILURES);
        let at_limit = counts && i64::from(failures) + 1 >= limit;
        let gives_up = at_limit || next_occurrence.is_some_and(|next| retry_at >= next);
        let reason = err.to_string();
        let short_reason = truncate_bytes(&reason, MAX_LAST_ERROR_BYTES);
        if gives_up {
            // Never replay missed occurrences one by one after downtime:
            // resume at the first occurrence after now (#318).
            let next = CronSchedule::parse(&cron_expr)
                .ok()
                .and_then(|cron| cron.next_after(now.max(due.scheduled_for)))
                .or(next_occurrence)
                .unwrap_or(retry_at);
            let enabled: Option<bool> = sqlx::query_scalar(
                "UPDATE schedules SET \
                    consecutive_failures = consecutive_failures + $1, \
                    enabled = $2, \
                    last_error = $3, next_fire_at = $4, retry_at = NULL, updated_at = $5 \
                 WHERE tenant_id = $6 AND id = $7 AND next_fire_at = $8 \
                   AND enabled = true AND archived_at IS NULL \
                 RETURNING enabled",
            )
            .bind(i32::from(counts))
            .bind(!at_limit)
            .bind(short_reason)
            .bind(next)
            .bind(now)
            .bind(due.tenant_id)
            .bind(due.schedule_id.as_uuid())
            .bind(due.scheduled_for)
            .fetch_optional(&self.pool)
            .await
            .map_err(map_sqlx_err)?;
            let Some(enabled) = enabled else {
                return Ok(FireOutcome::NotDue);
            };
            sqlx::query(
                "INSERT INTO schedule_firings \
                    (schedule_id, scheduled_for, tenant_id, work_item_id, outcome, fired_at) \
                 VALUES ($1, $2, $3, NULL, 'failed', $4) ON CONFLICT DO NOTHING",
            )
            .bind(due.schedule_id.as_uuid())
            .bind(due.scheduled_for)
            .bind(due.tenant_id)
            .bind(now)
            .execute(&self.pool)
            .await
            .map_err(map_sqlx_err)?;
            return Ok(FireOutcome::Failed {
                reason,
                disabled: !enabled,
            });
        }
        sqlx::query(
            "UPDATE schedules SET \
                consecutive_failures = consecutive_failures + $1, \
                last_error = $2, retry_at = $3, updated_at = $4 \
             WHERE tenant_id = $5 AND id = $6 AND next_fire_at = $7 \
               AND enabled = true AND archived_at IS NULL",
        )
        .bind(i32::from(counts))
        .bind(short_reason)
        .bind(retry_at)
        .bind(now)
        .bind(due.tenant_id)
        .bind(due.schedule_id.as_uuid())
        .bind(due.scheduled_for)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        Ok(FireOutcome::Failed {
            reason,
            disabled: false,
        })
    }
}
