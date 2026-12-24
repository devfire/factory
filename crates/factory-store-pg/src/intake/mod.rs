//! PostgreSQL persistence for work intake (issue #146): work items, intake
//! rules, lock-free-ref-then-atomic backlog dispatch, and the generation-fenced
//! coalesced status outbox.

pub(crate) mod dispatch;
pub(crate) mod outbox;
pub(crate) mod rules;
mod schedule_fire;
mod schedule_rows;
mod schedules;
pub(crate) mod webhooks;
pub(crate) mod work_item_rows;
pub(crate) mod work_items;
