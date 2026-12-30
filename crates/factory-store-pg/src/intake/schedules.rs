//! PostgreSQL [`ScheduleStore`]: tenant-admin CRUD and the due scan. Firing
//! lives in `schedule_fire`.

use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use factory_core::error::IntakeStoreError;
use factory_core::identity::AuthContext;
use factory_core::ids::{RepositoryId, ScheduleId};
use factory_core::intake::{
    CronSchedule, DueSchedule, FireOutcome, MAX_RECENT_SCHEDULE_FIRINGS, MAX_SCHEDULES_PAGE,
    MAX_SCHEDULES_PAGE_QUERY, MAX_SCHEDULES_PER_TENANT, Schedule, ScheduleFiring,
    ScheduleListCursor, SchedulePatch, ScheduleSpec, ScheduleStore, validate_work_item_run_inputs,
};
use uuid::Uuid;

use crate::PgStore;
use crate::db::{encode_json, is_unique_violation, lock_tenant_tx, map_sqlx_err};
use crate::intake::rules::{validate_workflow_ref_for_patch_tx, validate_workflow_ref_tx};
use crate::intake::schedule_rows::{
    SCHEDULE_COLUMNS, SCHEDULE_FIRING_COLUMNS, ScheduleFiringRow, ScheduleRow,
};
use crate::repositories::lock_repository_tx;

/// The first occurrence of `cron_expr` after `now`.
fn first_fire(cron_expr: &str, now: DateTime<Utc>) -> Result<DateTime<Utc>, IntakeStoreError> {
    CronSchedule::parse(cron_expr)
        .map_err(|e| e.to_string())
        .and_then(|cron| {
            cron.next_after(now)
                .ok_or_else(|| "cron never fires".to_owned())
        })
        .map_err(|reason| IntakeStoreError::InvalidIntakeRequest { reason })
}

fn write_error(err: sqlx::Error, name: &str) -> IntakeStoreError {
    if is_unique_violation(&err, None) {
        IntakeStoreError::ScheduleConflict {
            reason: format!("a schedule named `{name}` already exists for this repository"),
        }
    } else {
        IntakeStoreError::from(map_sqlx_err(err))
    }
}

fn apply(mut spec: ScheduleSpec, patch: &SchedulePatch) -> ScheduleSpec {
    // Destructured so a new patch field cannot be silently ignored.
    let SchedulePatch {
        name,
        enabled,
        cron_expr,
        target_ref,
        prompt,
        workflow_id,
        verify_command,
        limits,
        priority,
        overlap_policy,
        misfire_policy,
    } = patch.clone();
    spec.name = name.unwrap_or(spec.name);
    spec.enabled = enabled.unwrap_or(spec.enabled);
    spec.cron_expr = cron_expr.unwrap_or(spec.cron_expr);
    spec.target_ref = target_ref.unwrap_or(spec.target_ref);
    spec.prompt = prompt.unwrap_or(spec.prompt);
    spec.workflow_id = workflow_id.unwrap_or(spec.workflow_id);
    spec.verify_command = verify_command.unwrap_or(spec.verify_command);
    if let Some(limits_patch) = limits {
        spec.limits = limits_patch.apply(&spec.limits);
    }
    spec.priority = priority.unwrap_or(spec.priority);
    spec.overlap_policy = overlap_policy.unwrap_or(spec.overlap_policy);
    spec.misfire_policy = misfire_policy.unwrap_or(spec.misfire_policy);
    spec
}

#[async_trait]
impl ScheduleStore for PgStore {
    async fn create_schedule(
        &self,
        auth: &AuthContext,
        spec: &ScheduleSpec,
        now: DateTime<Utc>,
    ) -> Result<Schedule, IntakeStoreError> {
        auth.require_admin("creating schedules")?;
        validate_work_item_run_inputs(&spec.prompt, &spec.verify_command, &spec.limits)?;
        let next_fire_at = first_fire(&spec.cron_expr, now)?;

        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;
        lock_repository_tx(&mut tx, auth.tenant_id, spec.repository_id).await?;
        validate_workflow_ref_tx(&mut tx, auth.tenant_id, spec.workflow_id).await?;
        // Serialize per-tenant creators so the count is stable when
        // the insert below runs: concurrent creates would otherwise
        // each count below the cap and all insert, exceeding it.
        lock_tenant_tx(&mut tx, auth.tenant_id).await?;
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM schedules WHERE tenant_id = $1 AND archived_at IS NULL",
        )
        .bind(auth.tenant_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;
        if u64::try_from(count).unwrap_or(u64::MAX) >= MAX_SCHEDULES_PER_TENANT {
            return Err(IntakeStoreError::ScheduleConflict {
                reason: format!("tenant reached max {MAX_SCHEDULES_PER_TENANT} schedules"),
            });
        }
        let row = sqlx::query_as::<_, ScheduleRow>(&format!(
            "INSERT INTO schedules ( \
                id, tenant_id, repository_id, workflow_id, name, enabled, cron_expr, target_ref, \
                prompt, verify_command_json, limits_json, priority, overlap_policy, \
                misfire_policy, created_by_user_id, created_by_login, next_fire_at, \
                created_at, updated_at \
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, \
                       $17, $18, $18) \
             RETURNING {SCHEDULE_COLUMNS}"
        ))
        .bind(ScheduleId::new().as_uuid())
        .bind(auth.tenant_id)
        .bind(spec.repository_id.as_uuid())
        .bind(spec.workflow_id.as_uuid())
        .bind(&spec.name)
        .bind(spec.enabled)
        .bind(&spec.cron_expr)
        .bind(&spec.target_ref)
        .bind(&spec.prompt)
        .bind(encode_json(&spec.verify_command)?)
        .bind(encode_json(&spec.limits)?)
        .bind(spec.priority.as_score())
        .bind(spec.overlap_policy.as_str())
        .bind(spec.misfire_policy.as_str())
        .bind(auth.user_id)
        .bind(&auth.login)
        .bind(next_fire_at)
        .bind(now)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| write_error(e, &spec.name))?;
        tx.commit().await.map_err(map_sqlx_err)?;
        row.into_domain().map_err(Into::into)
    }

    async fn list_schedules(
        &self,
        auth: &AuthContext,
        repository_id: Option<RepositoryId>,
        limit: u32,
        after: Option<ScheduleListCursor>,
    ) -> Result<Vec<Schedule>, IntakeStoreError> {
        let (after_at, after_id) =
            after.map_or((None, None), |c| (Some(c.created_at), Some(c.id.as_uuid())));
        let rows = sqlx::query_as::<_, ScheduleRow>(&format!(
            "SELECT {SCHEDULE_COLUMNS} FROM schedules \
             WHERE tenant_id = $1 AND archived_at IS NULL \
               AND ($2::uuid IS NULL OR repository_id = $2) \
               AND ($3::timestamptz IS NULL OR (created_at, id) < ($3, $4)) \
             ORDER BY created_at DESC, id DESC LIMIT $5"
        ))
        .bind(auth.tenant_id)
        .bind(repository_id.map(|r| r.as_uuid()))
        .bind(after_at)
        .bind(after_id)
        .bind(i64::from(limit.clamp(1, MAX_SCHEDULES_PAGE_QUERY)))
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        rows.into_iter()
            .map(|row| row.into_domain().map_err(Into::into))
            .collect()
    }

    async fn get_schedule(
        &self,
        auth: &AuthContext,
        id: ScheduleId,
    ) -> Result<Schedule, IntakeStoreError> {
        sqlx::query_as::<_, ScheduleRow>(&format!(
            "SELECT {SCHEDULE_COLUMNS} FROM schedules \
             WHERE tenant_id = $1 AND id = $2 AND archived_at IS NULL"
        ))
        .bind(auth.tenant_id)
        .bind(id.as_uuid())
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_err)?
        .ok_or(IntakeStoreError::ScheduleNotFound(id))?
        .into_domain()
        .map_err(Into::into)
    }

    async fn update_schedule(
        &self,
        auth: &AuthContext,
        id: ScheduleId,
        patch: &SchedulePatch,
        now: DateTime<Utc>,
    ) -> Result<Schedule, IntakeStoreError> {
        auth.require_admin("updating schedules")?;
        // The repository is immutable, so it can be read before locking and
        // then locked first, matching the canonical lock order.
        let repository_id = self.get_schedule(auth, id).await?.spec.repository_id;
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;
        lock_repository_tx(&mut tx, auth.tenant_id, repository_id).await?;
        let current = sqlx::query_as::<_, ScheduleRow>(&format!(
            "SELECT {SCHEDULE_COLUMNS} FROM schedules \
             WHERE tenant_id = $1 AND id = $2 AND archived_at IS NULL FOR UPDATE"
        ))
        .bind(auth.tenant_id)
        .bind(id.as_uuid())
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx_err)?
        .ok_or(IntakeStoreError::ScheduleNotFound(id))?
        .into_domain()?;

        let was_enabled = current.spec.enabled;
        let old_cron = current.spec.cron_expr.clone();
        let spec = apply(current.spec.clone(), patch);
        // Issue #241: whoever last changes the run-defining fields authored
        // the instructions that will run, so they (not the creator) are
        // blocked from approving the resulting run.
        let run_defining_changed = spec.prompt != current.spec.prompt
            || spec.workflow_id != current.spec.workflow_id
            || spec.target_ref != current.spec.target_ref
            || spec.verify_command != current.spec.verify_command
            || spec.limits != current.spec.limits;
        let last_edited_by_user_id = if run_defining_changed {
            Some(auth.user_id)
        } else {
            current.last_edited_by_user_id
        };
        validate_work_item_run_inputs(&spec.prompt, &spec.verify_command, &spec.limits)?;
        let re_enabled = spec.enabled && !was_enabled;
        validate_workflow_ref_for_patch_tx(
            &mut tx,
            auth.tenant_id,
            spec.workflow_id,
            was_enabled,
            spec.enabled,
            patch.workflow_id.is_some(),
        )
        .await?;
        let reschedule = re_enabled || spec.cron_expr != old_cron;
        let next_fire_at = if reschedule {
            first_fire(&spec.cron_expr, now)?
        } else {
            current.next_fire_at
        };

        let row = sqlx::query_as::<_, ScheduleRow>(&format!(
            "UPDATE schedules SET \
                workflow_id = $1, name = $2, enabled = $3, cron_expr = $4, target_ref = $5, \
                prompt = $6, verify_command_json = $7, limits_json = $8, priority = $9, \
                overlap_policy = $10, misfire_policy = $11, next_fire_at = $12, \
                retry_at = CASE WHEN $13 THEN NULL ELSE retry_at END, \
                consecutive_failures = CASE WHEN $13 THEN 0 ELSE consecutive_failures END, \
                last_error = CASE WHEN $13 THEN NULL ELSE last_error END, updated_at = $14, \
                last_edited_by_user_id = $17 \
             WHERE tenant_id = $15 AND id = $16 RETURNING {SCHEDULE_COLUMNS}"
        ))
        .bind(spec.workflow_id.as_uuid())
        .bind(&spec.name)
        .bind(spec.enabled)
        .bind(&spec.cron_expr)
        .bind(&spec.target_ref)
        .bind(&spec.prompt)
        .bind(encode_json(&spec.verify_command)?)
        .bind(encode_json(&spec.limits)?)
        .bind(spec.priority.as_score())
        .bind(spec.overlap_policy.as_str())
        .bind(spec.misfire_policy.as_str())
        .bind(next_fire_at)
        .bind(reschedule)
        .bind(now)
        .bind(auth.tenant_id)
        .bind(id.as_uuid())
        .bind(last_edited_by_user_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| write_error(e, &spec.name))?;
        tx.commit().await.map_err(map_sqlx_err)?;
        row.into_domain().map_err(Into::into)
    }

    async fn archive_schedule(
        &self,
        auth: &AuthContext,
        id: ScheduleId,
        now: DateTime<Utc>,
    ) -> Result<(), IntakeStoreError> {
        auth.require_admin("deleting schedules")?;
        let res = sqlx::query(
            "UPDATE schedules SET archived_at = $1, enabled = false, updated_at = $1 \
             WHERE tenant_id = $2 AND id = $3 AND archived_at IS NULL",
        )
        .bind(now)
        .bind(auth.tenant_id)
        .bind(id.as_uuid())
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        if res.rows_affected() == 0 {
            return Err(IntakeStoreError::ScheduleNotFound(id));
        }
        Ok(())
    }

    async fn list_due_schedules(
        &self,
        now: DateTime<Utc>,
        limit: u32,
    ) -> Result<Vec<DueSchedule>, IntakeStoreError> {
        let rows: Vec<(Uuid, Uuid, Uuid, DateTime<Utc>, Option<DateTime<Utc>>)> = sqlx::query_as(
            "SELECT id, tenant_id, repository_id, next_fire_at, retry_at FROM schedules \
             WHERE enabled = true AND archived_at IS NULL AND next_fire_at <= $1 \
             AND (retry_at IS NULL OR retry_at <= $1) \
             ORDER BY next_fire_at ASC, id ASC LIMIT $2",
        )
        .bind(now)
        .bind(i64::from(limit.clamp(1, MAX_SCHEDULES_PAGE)))
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        Ok(rows
            .into_iter()
            .map(
                |(id, tenant_id, repository_id, scheduled_for, retry_at)| DueSchedule {
                    schedule_id: ScheduleId::from_uuid(id),
                    tenant_id,
                    repository_id: RepositoryId::from_uuid(repository_id),
                    scheduled_for,
                    retry_at,
                },
            )
            .collect())
    }

    async fn next_schedule_due(
        &self,
        now: DateTime<Utc>,
    ) -> Result<Option<Duration>, IntakeStoreError> {
        // `GREATEST` ignores a `NULL` retry time.
        let millis: Option<i64> = sqlx::query_scalar(
            "SELECT (EXTRACT(EPOCH FROM MIN(GREATEST(next_fire_at, retry_at)) - $1) * 1000)::BIGINT \
             FROM schedules WHERE enabled = true AND archived_at IS NULL",
        )
        .bind(now)
        .fetch_one(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        Ok(crate::db::due_in(millis))
    }

    async fn fire_schedule(
        &self,
        due: &DueSchedule,
        now: DateTime<Utc>,
    ) -> Result<FireOutcome, IntakeStoreError> {
        self.fire_schedule_inner(due, now).await
    }

    async fn list_schedule_firings(
        &self,
        auth: &AuthContext,
        schedule_id: ScheduleId,
        limit: u32,
    ) -> Result<Vec<ScheduleFiring>, IntakeStoreError> {
        let rows = sqlx::query_as::<_, ScheduleFiringRow>(&format!(
            "SELECT {SCHEDULE_FIRING_COLUMNS} FROM schedule_firings \
             WHERE tenant_id = $1 AND schedule_id = $2 \
             ORDER BY fired_at DESC, scheduled_for DESC LIMIT $3"
        ))
        .bind(auth.tenant_id)
        .bind(schedule_id.as_uuid())
        .bind(i64::from(limit.clamp(1, MAX_RECENT_SCHEDULE_FIRINGS)))
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        rows.into_iter()
            .map(|row| row.into_domain().map_err(Into::into))
            .collect()
    }
}
