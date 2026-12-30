//! Embedded Web UI: server-rendered pages for runs, workflows, and LLM
//! provider connections. Each concern lives in its own module; this file
//! only declares them and re-exports the surface that `crate::ui::*`
//! callers (routes in `crate`, SSE snapshots in `crate::sse`) depend on.

mod common;
mod llm_providers;
pub mod mcp_servers;
mod repositories;
mod rows;
mod run_detail;
mod run_start;
mod run_timeline;
mod run_trace;
mod runs;
mod schedules;
mod skills;
mod snapshot;
mod states;
mod task_logs;
mod trace_destinations;
mod work_items;
mod workflow;
mod workflow_llm_bindings;
mod workflow_validate;
mod workflows;

pub use common::SanitizedHtml;
pub use llm_providers::{disconnect_llm_provider, list_llm_providers, set_llm_provider_enabled};
pub use mcp_servers::{
    clear_mcp_oauth, create_mcp_server, delete_mcp_server, list_mcp_servers, set_mcp_server_enabled,
};
pub use repositories::{
    disconnect_connection, list_repositories, register_repositories, remove_repository,
};
pub use run_detail::{UiDecisionForm, cancel_run, decide_approval, run_detail};
pub use run_start::{UiCreateRunForm, create_run, run_new};
pub use runs::index;
pub use schedules::{
    create_schedule, delete_schedule, list_schedules, set_schedule_enabled, update_schedule,
};
pub use skills::{create_skill, delete_skill, list_skills, parse_skill_import, skill_new};
pub use task_logs::download_task_log;
pub use trace_destinations::{
    create_trace_destination, delete_trace_destination, list_trace_destinations,
    requeue_trace_exports, update_trace_destination,
};
pub(crate) use work_items::backlog_filter;
pub use work_items::{
    cancel_work_item, list_work_items, retry_work_item, update_work_item_priority, work_item_detail,
};
pub use workflow_llm_bindings::{
    bind_workflow_llm, load_workflow_llm_bindings, unbind_workflow_llm,
};
pub use workflow_validate::workflow_validate;
pub use workflows::{
    SafeScriptJson, bind_workflow_mcp, create_workflow, create_workflow_revision, delete_workflow,
    unbind_workflow_mcp, workflow_detail, workflow_edit, workflow_new, workflow_snapshot,
    workflows,
};

pub(crate) use common::{MAX_UI_RUNS, MAX_UI_WORKFLOW_RUNS};
pub(crate) use run_detail::artifact_detail;
pub(crate) use runs::pipeline;
pub(crate) use snapshot::{RunsSnapshot, runs_snapshot};
pub(crate) use workflows::{WorkflowsSnapshot, workflows_snapshot};
