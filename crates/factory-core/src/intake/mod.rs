//! Autonomous work intake domain models, rules, prompt building, and store
//! ports (issue #146).

pub mod cron;
pub mod ports;
pub mod prompt;
pub mod rules;
pub mod schedule;
pub mod types;
pub mod webhooks;

pub use cron::{CronError, CronSchedule, MAX_CRON_EXPR_BYTES};
pub use ports::{IntakeRuleStore, StatusOutboxStore, WorkItemStore};
pub use prompt::{render_work_item_prompt, validate_work_item_run_inputs};
pub use rules::{
    IntakeRule, IntakeRuleListCursor, IntakeRulePatch, NewIntakeRule, TriggerFilter, TriggerKind,
};
pub use schedule::{
    DueSchedule, FireOutcome, MAX_CONSECUTIVE_SCHEDULE_FAILURES, MAX_RECENT_SCHEDULE_FIRINGS,
    MAX_SCHEDULES_PAGE, MAX_SCHEDULES_PAGE_QUERY, MisfirePolicy, OverlapPolicy,
    SCHEDULE_MISFIRE_GRACE, Schedule, ScheduleFiring, ScheduleFiringOutcome, ScheduleListCursor,
    SchedulePatch, ScheduleSpec, ScheduleStore,
};
pub use types::{
    ClaimedOutboxItem, DispatchCandidate, DispatchOutcome, EnqueueOutcome,
    MAX_ACTIVE_WORK_ITEMS_PER_TENANT, MAX_INTAKE_RULES_PAGE_QUERY, MAX_INTAKE_RULES_PER_TENANT,
    MAX_SCHEDULES_PER_TENANT, MAX_WORK_ITEM_BODY_BYTES, MAX_WORK_ITEM_PROMPT_BYTES,
    MAX_WORK_ITEM_TITLE_BYTES, MAX_WORK_ITEMS_PAGE, MAX_WORK_ITEMS_PAGE_QUERY, NewWorkItem,
    RunWorkOrigin, WorkItem, WorkItemCreator, WorkItemFilter, WorkItemListCursor, WorkItemPatch,
    WorkItemStatus, WorkPriority, WorkSourceKind,
};
pub use webhooks::{
    OutboxRenderContext, WebhookDeliveryRecord, WebhookDeliveryStore, WebhookIngestOutcome,
    WebhookOutcome, WebhookRepoTarget,
};
