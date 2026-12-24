//! Autonomous work intake domain models, rules, prompt building, and store
//! ports (issue #146).

pub mod ports;
pub mod prompt;
pub mod rules;
pub mod types;
pub mod webhooks;

pub use ports::{IntakeRuleStore, StatusOutboxStore, WorkItemStore};
pub use prompt::{render_work_item_prompt, truncate_utf8_bytes, validate_work_item_run_inputs};
pub use rules::{IntakeRule, IntakeRulePatch, NewIntakeRule, TriggerFilter, TriggerKind};
pub use types::{
    ClaimedOutboxItem, DispatchCandidate, DispatchOutcome, EnqueueOutcome,
    MAX_ACTIVE_WORK_ITEMS_PER_TENANT, MAX_INTAKE_RULES_PER_TENANT, MAX_SCHEDULES_PER_TENANT,
    MAX_WORK_ITEM_BODY_BYTES, MAX_WORK_ITEM_PROMPT_BYTES, MAX_WORK_ITEM_TITLE_BYTES,
    MAX_WORK_ITEMS_PAGE, NewWorkItem, OutboxStatus, RunWorkOrigin, WorkItem, WorkItemCreator,
    WorkItemFilter, WorkItemPatch, WorkItemStatus, WorkPriority, WorkSourceKind,
};
pub use webhooks::{
    OutboxRenderContext, WebhookDeliveryRecord, WebhookDeliveryStore, WebhookIngestOutcome,
    WebhookOutcome, WebhookRepoTarget,
};
