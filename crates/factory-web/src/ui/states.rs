//! Human-readable rendering of workflow state definitions (kind, targets,
//! task/choice/gate details) for the workflow detail page.

use factory_dsl::{
    CommandAction, GitPublishAction, IdempotencyMode, NetworkPolicy, OmpYoloAction, StateDef,
    TaskAction, WorkflowDef, WorkspaceAccess,
};

pub(super) struct WorkflowStateRow {
    pub(super) name: String,
    pub(super) kind: &'static str,
    pub(super) is_start: bool,
    pub(super) targets: String,
    pub(super) details: String,
}

fn state_kind(state: &StateDef) -> &'static str {
    match state {
        StateDef::Task(_) => "task",
        StateDef::WaitForApproval(_) => "wait_for_approval",
        StateDef::Choice(_) => "choice",
        StateDef::Pass(_) => "pass",
        StateDef::Succeed(_) => "succeed",
        StateDef::Fail(_) => "fail",
    }
}

pub(super) fn state_rows(def: &WorkflowDef) -> Vec<WorkflowStateRow> {
    def.states
        .iter()
        .map(|(name, state)| {
            let targets = factory_dsl::validate::outgoing_targets(state);
            WorkflowStateRow {
                name: name.clone(),
                kind: state_kind(state),
                is_start: *name == def.start_at,
                targets: if targets.is_empty() {
                    "— (terminal)".to_owned()
                } else {
                    targets.join(", ")
                },
                details: state_details(state),
            }
        })
        .collect()
}

fn workspace_label(workspace: WorkspaceAccess) -> &'static str {
    match workspace {
        WorkspaceAccess::ReadOnly => "read_only",
        WorkspaceAccess::WritableWorktree => "writable_worktree",
    }
}

fn network_label(network: NetworkPolicy) -> &'static str {
    match network {
        NetworkPolicy::Disabled => "disabled",
        NetworkPolicy::Enabled => "enabled",
    }
}

fn idempotency_label(mode: IdempotencyMode) -> &'static str {
    match mode {
        IdempotencyMode::SafeToRepeat => "safe_to_repeat",
        IdempotencyMode::RequiresReconciliation => "requires_reconciliation",
    }
}

fn state_details(state: &StateDef) -> String {
    match state {
        StateDef::Task(task) => {
            let (action, workspace, network) = match task.action {
                TaskAction::OmpYolo(OmpYoloAction {
                    workspace, network, ..
                }) => ("omp_yolo", Some(workspace), network),
                TaskAction::Command(CommandAction {
                    workspace, network, ..
                }) => ("command", Some(workspace), network),
                TaskAction::GitPublish(GitPublishAction { network, .. }) => {
                    ("git_publish", None, network)
                }
            };
            // `git_publish` always runs in a writable worktree, so there
            // is no author-configurable workspace to show for it.
            let mut parts = vec![format!("action: {action}")];
            if let Some(workspace) = workspace {
                parts.push(format!("workspace: {}", workspace_label(workspace)));
            }
            parts.push(format!("network: {}", network_label(network)));
            parts.push(format!(
                "idempotency: {}",
                idempotency_label(task.effective_idempotency())
            ));
            if !task.retry.is_empty() {
                parts.push(format!("retry: {} rule(s)", task.retry.len()));
            }
            if !task.catch.is_empty() {
                parts.push(format!("catch: {} rule(s)", task.catch.len()));
            }
            if task.end {
                parts.push("end: true".to_owned());
            }
            parts.join(" · ")
        }
        StateDef::WaitForApproval(gate) => {
            format!(
                "plan: {} · timeout: {}s · prompt: {}",
                gate.plan_artifact, gate.timeout_secs, gate.prompt
            )
        }
        StateDef::Choice(choice) => match &choice.default {
            Some(default) => format!("{} choice(s) · default: {default}", choice.choices.len()),
            None => format!("{} choice(s) · no default", choice.choices.len()),
        },
        StateDef::Pass(pass) => {
            if pass.end {
                "end: true".to_owned()
            } else {
                "—".to_owned()
            }
        }
        StateDef::Succeed(_) => "terminal success".to_owned(),
        StateDef::Fail(fail) => format!("{}: {}", fail.error_code, fail.cause),
    }
}
