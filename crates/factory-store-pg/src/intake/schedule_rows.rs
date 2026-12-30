//! Row decoding for `schedules` and `schedule_firings`.

use chrono::{DateTime, Utc};
use factory_core::error::SharedStoreError;
use factory_core::ids::{RepositoryId, ScheduleId, WorkItemId, WorkflowId};
use factory_core::intake::{
    MisfirePolicy, OverlapPolicy, Schedule, ScheduleFiring, ScheduleFiringOutcome, ScheduleSpec,
    WorkPriority,
};
use sqlx::FromRow;
use uuid::Uuid;

use crate::db::decode_json;

#[derive(FromRow)]
pub(super) struct ScheduleRow {
    id: Uuid,
    tenant_id: Uuid,
    repository_id: Uuid,
    workflow_id: Uuid,
    name: String,
    enabled: bool,
    cron_expr: String,
    target_ref: String,
    prompt: String,
    verify_command_json: serde_json::Value,
    limits_json: serde_json::Value,
    priority: i16,
    overlap_policy: String,
    misfire_policy: String,
    created_by_user_id: Option<Uuid>,
    last_edited_by_user_id: Option<Uuid>,
    next_fire_at: DateTime<Utc>,
    retry_at: Option<DateTime<Utc>>,
    last_fired_at: Option<DateTime<Utc>>,
    consecutive_failures: i32,
    last_error: Option<String>,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

pub(super) const SCHEDULE_COLUMNS: &str = "id, tenant_id, repository_id, workflow_id, name, \
    enabled, cron_expr, target_ref, prompt, verify_command_json, limits_json, priority, \
    overlap_policy, misfire_policy, created_by_user_id, last_edited_by_user_id, \
    next_fire_at, retry_at, last_fired_at, \
    consecutive_failures, last_error, created_at, updated_at";

fn decode_err(message: String) -> SharedStoreError {
    SharedStoreError::Decode {
        entity: "schedule",
        message,
        source: None,
    }
}

impl ScheduleRow {
    pub(super) fn into_domain(self) -> Result<Schedule, SharedStoreError> {
        let verify_command =
            decode_json(self.verify_command_json, "schedule", "verify_command_json")?;
        let limits = decode_json(self.limits_json, "schedule", "limits_json")?;
        let priority = WorkPriority::from_score(self.priority)
            .ok_or_else(|| decode_err(format!("unknown priority {}", self.priority)))?;
        let overlap_policy = OverlapPolicy::parse(&self.overlap_policy)
            .ok_or_else(|| decode_err(format!("unknown overlap {:?}", self.overlap_policy)))?;
        let misfire_policy = MisfirePolicy::parse(&self.misfire_policy)
            .ok_or_else(|| decode_err(format!("unknown misfire {:?}", self.misfire_policy)))?;
        let consecutive_failures = u32::try_from(self.consecutive_failures)
            .map_err(|_| decode_err("negative consecutive_failures".to_owned()))?;
        Ok(Schedule {
            id: ScheduleId::from_uuid(self.id),
            tenant_id: self.tenant_id,
            spec: ScheduleSpec {
                repository_id: RepositoryId::from_uuid(self.repository_id),
                name: self.name,
                enabled: self.enabled,
                cron_expr: self.cron_expr,
                target_ref: self.target_ref,
                prompt: self.prompt,
                workflow_id: WorkflowId::from_uuid(self.workflow_id),
                verify_command,
                limits,
                priority,
                overlap_policy,
                misfire_policy,
            },
            created_by_user_id: self.created_by_user_id,
            last_edited_by_user_id: self.last_edited_by_user_id,
            next_fire_at: self.next_fire_at,
            retry_at: self.retry_at,
            last_fired_at: self.last_fired_at,
            consecutive_failures,
            last_error: self.last_error,
            created_at: self.created_at,
            updated_at: self.updated_at,
        })
    }
}

#[derive(FromRow)]
pub(super) struct ScheduleFiringRow {
    schedule_id: Uuid,
    scheduled_for: DateTime<Utc>,
    work_item_id: Option<Uuid>,
    outcome: String,
    reason: Option<String>,
    fired_at: DateTime<Utc>,
}

pub(super) const SCHEDULE_FIRING_COLUMNS: &str =
    "schedule_id, scheduled_for, work_item_id, outcome, reason, fired_at";

impl ScheduleFiringRow {
    pub(super) fn into_domain(self) -> Result<ScheduleFiring, SharedStoreError> {
        let outcome = ScheduleFiringOutcome::parse(&self.outcome).ok_or_else(|| {
            SharedStoreError::Decode {
                entity: "schedule_firing",
                message: format!("unknown outcome {:?}", self.outcome),
                source: None,
            }
        })?;
        Ok(ScheduleFiring {
            schedule_id: ScheduleId::from_uuid(self.schedule_id),
            scheduled_for: self.scheduled_for,
            work_item_id: self.work_item_id.map(WorkItemId::from_uuid),
            outcome,
            reason: self.reason,
            fired_at: self.fired_at,
        })
    }
}
