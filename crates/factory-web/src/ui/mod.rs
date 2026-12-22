//! Embedded Web UI: server-rendered pages for runs, workflows, and LLM
//! provider connections. Each concern lives in its own module; this file
//! only declares them and re-exports the surface that `crate::ui::*`
//! callers (routes in `crate`, SSE snapshots in `crate::sse`) depend on.

mod common;
mod llm_providers;
mod rows;
mod run_detail;
mod runs;
mod skills;
mod snapshot;
mod states;
mod task_logs;
mod workflow;
mod workflows;

pub use common::SanitizedHtml;
pub use llm_providers::{disconnect_llm_provider, list_llm_providers, set_llm_provider_enabled};
pub use run_detail::{UiDecisionForm, decide_approval, run_detail};
pub use runs::index;
pub use skills::{create_skill, delete_skill, list_skills, parse_skill_import, skill_new};
pub use task_logs::download_task_log;
pub use workflows::{
    SafeScriptJson, create_workflow, create_workflow_revision, delete_workflow, workflow_detail,
    workflow_edit, workflow_new, workflow_snapshot, workflow_validate, workflows,
};

pub(crate) use common::{MAX_UI_RUNS, MAX_UI_WORKFLOW_RUNS};
pub(crate) use run_detail::artifact_detail;
pub(crate) use runs::pipeline;
pub(crate) use snapshot::runs_snapshot;
pub(crate) use workflows::workflows_snapshot;
