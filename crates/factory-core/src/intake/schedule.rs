//! Recurring schedule domain types and persistence port (issue #146 Phase 3).

use async_trait::async_trait;
use chrono::{DateTime, TimeDelta, Utc};
use std::time::Duration;
use uuid::Uuid;

use crate::error::IntakeStoreError;
use crate::identity::AuthContext;
use crate::ids::{RepositoryId, ScheduleId, WorkItemId, WorkflowId};
use crate::model::{LimitCeiling, LimitCeilingPatch};

use super::types::WorkPriority;

/// Consecutive permanent firing failures after which a schedule is disabled.
pub const MAX_CONSECUTIVE_SCHEDULE_FAILURES: u32 = 5;
/// Lateness beyond which [`MisfirePolicy::Skip`] drops a firing.
pub const SCHEDULE_MISFIRE_GRACE: TimeDelta = TimeDelta::minutes(5);
/// Maximum number of recent firing records returned with a schedule.
pub const MAX_RECENT_SCHEDULE_FIRINGS: u32 = 20;
/// Largest page returned when listing schedules.
pub const MAX_SCHEDULES_PAGE: u32 = 200;
/// One above [`MAX_SCHEDULES_PAGE`] so a caller asking for `limit + 1` at
/// the maximum public page size can still learn whether another page exists.
pub const MAX_SCHEDULES_PAGE_QUERY: u32 = 201;

/// Keyset cursor for schedule lists ordered by `created_at DESC, id DESC`:
/// the sort key and id of the last row of the previous page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScheduleListCursor {
    pub created_at: DateTime<Utc>,
    pub id: ScheduleId,
}

/// What to do when a firing finds the previous one still active.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum OverlapPolicy {
    /// Drop the firing.
    #[default]
    Skip,
    /// Add another item to the backlog.
    Queue,
}

db_enum!(OverlapPolicy, parse_opt {
    Skip => "skip",
    Queue => "queue",
});

/// What to do with a firing that is overdue, for example after downtime.
/// Either way missed firings are never replayed one by one.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum MisfirePolicy {
    /// Fire once to catch up.
    #[default]
    FireOnce,
    /// Drop it if later than [`SCHEDULE_MISFIRE_GRACE`].
    Skip,
}

db_enum!(MisfirePolicy, parse_opt {
    FireOnce => "fire_once",
    Skip => "skip",
});

/// The caller-supplied settings of a schedule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScheduleSpec {
    pub repository_id: RepositoryId,
    pub name: String,
    pub enabled: bool,
    pub cron_expr: String,
    pub target_ref: String,
    pub prompt: String,
    pub workflow_id: WorkflowId,
    pub verify_command: Vec<String>,
    pub limits: LimitCeiling,
    pub priority: WorkPriority,
    pub overlap_policy: OverlapPolicy,
    pub misfire_policy: MisfirePolicy,
}

/// Partial update of a [`Schedule`]; the repository cannot change.
#[derive(Debug, Clone, Default)]
pub struct SchedulePatch {
    pub name: Option<String>,
    pub enabled: Option<bool>,
    pub cron_expr: Option<String>,
    pub target_ref: Option<String>,
    pub prompt: Option<String>,
    pub workflow_id: Option<WorkflowId>,
    pub verify_command: Option<Vec<String>>,
    pub limits: Option<LimitCeilingPatch>,
    pub priority: Option<WorkPriority>,
    pub overlap_policy: Option<OverlapPolicy>,
    pub misfire_policy: Option<MisfirePolicy>,
}

/// A durable recurring schedule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Schedule {
    pub id: ScheduleId,
    pub tenant_id: Uuid,
    pub spec: ScheduleSpec,
    pub created_by_user_id: Option<Uuid>,
    /// Author of the current run-defining fields (prompt, workflow, target
    /// ref, verify command, limits); set when an edit changes them.
    pub last_edited_by_user_id: Option<Uuid>,
    pub next_fire_at: DateTime<Utc>,
    /// When the due occurrence may be retried after a failed firing; the
    /// occurrence itself stays in `next_fire_at` until it succeeds or is
    /// given up (issue #255).
    pub retry_at: Option<DateTime<Utc>>,
    pub last_fired_at: Option<DateTime<Utc>>,
    pub consecutive_failures: u32,
    pub last_error: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl Schedule {
    /// User blocked from approving runs this schedule fires: whoever
    /// authored the instructions that will run (last run-defining editor,
    /// else the creator). See issue #241.
    #[must_use]
    pub const fn sod_blocked_user_id(&self) -> Option<Uuid> {
        match self.last_edited_by_user_id {
            Some(editor) => Some(editor),
            None => self.created_by_user_id,
        }
    }
}

/// A due schedule found by the lock-free scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DueSchedule {
    pub schedule_id: ScheduleId,
    pub tenant_id: Uuid,
    pub repository_id: RepositoryId,
    /// The occurrence observed; firing is a no-op once it has moved on.
    pub scheduled_for: DateTime<Utc>,
    /// The retry timestamp observed on the scan (`None` for the initial
    /// attempt); fences concurrent replicas from recording the same failure
    /// twice (#445).
    pub retry_at: Option<DateTime<Utc>>,
}

/// Outcome recorded for a handled schedule occurrence in `schedule_firings`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScheduleFiringOutcome {
    Enqueued,
    SkippedOverlap,
    SkippedMisfire,
    Failed,
}

db_enum!(ScheduleFiringOutcome, parse_opt {
    Enqueued => "enqueued",
    SkippedOverlap => "skipped_overlap",
    SkippedMisfire => "skipped_misfire",
    Failed => "failed",
});

/// One recorded firing of a schedule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScheduleFiring {
    pub schedule_id: ScheduleId,
    pub scheduled_for: DateTime<Utc>,
    pub work_item_id: Option<WorkItemId>,
    pub outcome: ScheduleFiringOutcome,
    pub reason: Option<String>,
    pub fired_at: DateTime<Utc>,
}

/// Result of firing one [`DueSchedule`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FireOutcome {
    Enqueued(WorkItemId),
    SkippedOverlap,
    SkippedMisfire,
    /// Another replica handled it, or the schedule changed meanwhile.
    NotDue,
    /// A permanent error was recorded against the schedule.
    Failed {
        reason: String,
        disabled: bool,
    },
}

/// Schedule administration and firing port.
#[async_trait]
pub trait ScheduleStore: Send + Sync + 'static {
    async fn create_schedule(
        &self,
        auth: &AuthContext,
        spec: &ScheduleSpec,
        now: DateTime<Utc>,
    ) -> Result<Schedule, IntakeStoreError>;

    /// Lists active schedules ordered by `created_at DESC, id DESC`.
    /// `after` is the keyset cursor of the last row of the previous page
    /// (`None` for the first page).
    async fn list_schedules(
        &self,
        auth: &AuthContext,
        repository_id: Option<RepositoryId>,
        limit: u32,
        after: Option<ScheduleListCursor>,
    ) -> Result<Vec<Schedule>, IntakeStoreError>;

    async fn get_schedule(
        &self,
        auth: &AuthContext,
        id: ScheduleId,
    ) -> Result<Schedule, IntakeStoreError>;

    async fn update_schedule(
        &self,
        auth: &AuthContext,
        id: ScheduleId,
        patch: &SchedulePatch,
        now: DateTime<Utc>,
    ) -> Result<Schedule, IntakeStoreError>;

    async fn archive_schedule(
        &self,
        auth: &AuthContext,
        id: ScheduleId,
        now: DateTime<Utc>,
    ) -> Result<(), IntakeStoreError>;

    /// Lock-free scan of enabled schedules due at `now`, oldest first.
    async fn list_due_schedules(
        &self,
        now: DateTime<Utc>,
        limit: u32,
    ) -> Result<Vec<DueSchedule>, IntakeStoreError>;

    /// How long until the next enabled schedule fires or retries.
    async fn next_schedule_due(
        &self,
        now: DateTime<Utc>,
    ) -> Result<Option<Duration>, IntakeStoreError>;

    /// Fires one schedule in its own transaction, at most once per occurrence
    /// across all replicas. `Err` means a transient failure worth retrying.
    async fn fire_schedule(
        &self,
        due: &DueSchedule,
        now: DateTime<Utc>,
    ) -> Result<FireOutcome, IntakeStoreError>;

    /// Lists recent firing records for one schedule, newest first.
    async fn list_schedule_firings(
        &self,
        auth: &AuthContext,
        schedule_id: ScheduleId,
        limit: u32,
    ) -> Result<Vec<ScheduleFiring>, IntakeStoreError>;
}
