use factory_core::model::{RunStatus, TaskStatus, WorkflowRun, WorkflowTask};
use factory_dsl::{StateDef, TaskAction, WorkflowDef, validate::outgoing_targets};
use std::collections::{BTreeMap, BTreeSet};

pub(super) struct Status {
    pub class: &'static str,
    pub label: &'static str,
}

impl Status {
    fn new(class: &'static str, label: &'static str) -> Self {
        Self { class, label }
    }

    pub(super) fn run(status: &RunStatus) -> Self {
        match status {
            RunStatus::Succeeded => Self::new("completed", "Succeeded"),
            RunStatus::Failed { .. } => Self::new("failed", "Failed"),
            RunStatus::TimedOut => Self::new("failed", "Timed out"),
            RunStatus::Cancelled => Self::new("cancelled", "Cancelled"),
            RunStatus::Pending => Self::new("pending", "Pending"),
            RunStatus::Running => Self::new("running", "Running"),
            RunStatus::WaitingApproval { .. } => Self::new("waiting", "Waiting approval"),
        }
    }

    pub(super) fn task(status: TaskStatus) -> Self {
        match status {
            TaskStatus::Blocked => Self::new("waiting", "Blocked"),
            TaskStatus::Ready => Self::new("pending", "Ready"),
            TaskStatus::Running => Self::new("running", "Running"),
            TaskStatus::WaitingApproval => Self::new("waiting", "Waiting"),
            TaskStatus::Succeeded => Self::new("completed", "Completed"),
            TaskStatus::Failed => Self::new("failed", "Failed"),
            TaskStatus::RetryScheduled => Self::new("waiting", "Retry scheduled"),
            TaskStatus::OutcomeUnknown => Self::new("waiting", "Outcome unknown"),
            TaskStatus::Cancelled => Self::new("cancelled", "Cancelled"),
        }
    }
}

pub(super) struct Pipeline {
    pub id: String,
    pub display_id: String,
    pub workflow_name: String,
    pub status: Status,
    pub stages: Vec<Stage>,
}

pub(super) struct Stage {
    pub name: String,
    pub icon: &'static str,
    pub status: Status,
    pub visits: usize,
    pub connected: bool,
    pub routes: Vec<String>,
}

impl Pipeline {
    pub(super) fn new(run: &WorkflowRun, tasks: &[WorkflowTask]) -> Self {
        let id = run.id.to_string();
        // A historical definition may no longer validate. Keep the task history accessible.
        let stages = match factory_dsl::parse_and_validate(&run.workflow_yaml) {
            Ok(def) => stages(
                &def,
                tasks.iter().map(|t| (t.state_name.as_str(), t.status)),
            ),
            Err(_) => Vec::new(),
        };
        Self {
            display_id: id.chars().take(13).collect(),
            id,
            workflow_name: run.workflow_name.clone(),
            status: Status::run(&run.status),
            stages,
        }
    }
}

fn icon(name: &str, state: &StateDef) -> &'static str {
    match state {
        StateDef::WaitForApproval(_) => "approval",
        StateDef::Choice(_) | StateDef::Pass(_) => "route",
        StateDef::Succeed(_) => "verify",
        StateDef::Fail(_) => "stop",
        StateDef::Task(task) => match task.action {
            TaskAction::Command { .. } => "verify",
            TaskAction::GitPublish { .. } => "publish",
            TaskAction::OmpYolo { .. } if name == "DraftPlan" => "plan",
            TaskAction::OmpYolo { .. } => "code",
        },
    }
}

pub(super) fn preview_stages(def: &WorkflowDef) -> Vec<Stage> {
    stages(def, std::iter::empty())
}

fn stages<'a>(
    def: &WorkflowDef,
    history: impl Iterator<Item = (&'a str, TaskStatus)>,
) -> Vec<Stage> {
    // list_tasks is chronological. A gate can be revisited with the same visit index.
    let mut activity = BTreeMap::new();
    for (name, status) in history {
        let entry = activity.entry(name).or_insert((0, status));
        entry.0 += 1;
        entry.1 = status;
    }

    // Follow the primary path first, then branches. Never connect two cards merely
    // because they are adjacent in the layout. Keep loop and branch targets explicit.
    let mut stack = vec![def.start_at.as_str()];
    let mut seen = BTreeSet::new();
    let mut result = Vec::with_capacity(def.states.len());
    while let Some(name) = stack.pop() {
        if !seen.insert(name) {
            continue;
        }
        let Some(state) = def.states.get(name) else {
            continue;
        };
        let targets = outgoing_targets(state);
        let connected = targets.first().is_some_and(|next| !seen.contains(next));
        let mut routes = Vec::new();
        for (index, target) in targets.iter().enumerate() {
            let primary = match state {
                StateDef::Task(task) => task.next.is_some(),
                StateDef::Choice(_) | StateDef::Succeed(_) | StateDef::Fail(_) => false,
                StateDef::Pass(_) | StateDef::WaitForApproval(_) => true,

            };
            if index == 0 && connected && primary {
                continue;
            }
            let label = match state {
                StateDef::WaitForApproval(_) if index == 0 => "Approve",
                StateDef::WaitForApproval(_) => "Reject",
                StateDef::Choice(c) if index == c.choices.len() => "Default",
                StateDef::Choice(_) => "Choice",
                StateDef::Task(t) if index != 0 || t.next.is_none() => "Catch",
                StateDef::Task(_) | StateDef::Pass(_) => "Next",
                StateDef::Succeed(_) | StateDef::Fail(_) => continue,
            };
            routes.push(format!("{label} → {target}"));
        }
        stack.extend(targets.into_iter().rev());
        let (visits, status) = match activity.get(name) {
            Some(&(count, latest)) => (count, Status::task(latest)),
            None => (0, Status::new("pending", "Not run")),
        };
        result.push(Stage {
            name: name.to_owned(),
            icon: icon(name, state),
            status,
            visits,
            connected,
            routes,
        });
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alternatives_are_not_connected_to_each_other() {
        let def = factory_dsl::parse_and_validate(
            r#"
version: "1"
name: branching
start_at: Check
states:
  Check:
    type: choice
    choices:
      - condition:
          boolean_equals: { variable: "$.ok", value: true }
        next: Ship
    default: Hold
  Ship: { type: succeed }
  Hold: { type: pass, end: true }
"#,
        )
        .unwrap();
        let line = stages(&def, std::iter::empty());
        assert_eq!(line[0].routes, ["Choice → Ship", "Default → Hold"]);
        assert_eq!(line[1].name, "Ship");
        assert!(!line[1].connected);
        assert_eq!(line[2].name, "Hold");
    }

    #[test]
    fn gate_loop_shows_latest_visit_and_unvisited_successors() {
        let def =
            factory_dsl::parse_and_validate(include_str!("../../../../examples/walking-skeleton.yaml"))
                .unwrap();
        let line = stages(
            &def,
            [
                ("DraftPlan", TaskStatus::Succeeded),
                ("WaitForApproval", TaskStatus::Succeeded),
                ("DraftPlan", TaskStatus::Succeeded),
                ("WaitForApproval", TaskStatus::WaitingApproval),
            ]
            .into_iter(),
        );
        assert_eq!(
            line.iter().map(|s| s.name.as_str()).collect::<Vec<_>>(),
            [
                "DraftPlan",
                "WaitForApproval",
                "Implement",
                "Verify",
                "Publish"
            ]
        );
        assert_eq!(line[1].routes, ["Reject → DraftPlan"]);
        assert_eq!(line[1].visits, 2);
        assert_eq!(line[1].status.label, "Waiting");
        assert_eq!(line[2].status.label, "Not run");
    }
}
