//! Row decoding for `schedules`.

use chrono::{DateTime, Utc};
use factory_core::error::StoreError;
use factory_core::ids::{RepositoryId, ScheduleId, WorkflowId};
use factory_core::intake::{MisfirePolicy, OverlapPolicy, Schedule, ScheduleSpec, WorkPriority};
use sqlx::FromRow;
use uuid::Uuid;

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

fn decode_err(message: String) -> StoreError {
    StoreError::Decode {
        entity: "schedule",
        message,
        source: None,
    }
}

impl ScheduleRow {
    pub(super) fn into_domain(self) -> Result<Schedule, StoreError> {
        let verify_command = serde_json::from_value(self.verify_command_json)
            .map_err(|e| decode_err(format!("invalid verify_command_json: {e}")))?;
        let limits = serde_json::from_value(self.limits_json)
            .map_err(|e| decode_err(format!("invalid limits_json: {e}")))?;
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
