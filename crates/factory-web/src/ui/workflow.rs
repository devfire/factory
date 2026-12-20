use factory_core::ids::TaskId;
use factory_core::model::{RunEvent, RunStatus, TaskStatus, WorkflowRun, WorkflowTask};
use factory_dsl::{StateDef, TaskAction, WorkflowDef, validate::outgoing_targets};
use std::collections::{BTreeMap, BTreeSet, HashMap};

#[derive(Clone)]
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
    /// Latest live events for this stage, oldest first, capped at
    /// `MAX_STAGE_EVENTS`; `events_total` keeps the full count so the
    /// strip can collapse the hidden prefix as "+N earlier".
    pub events: Vec<StageEvent>,
    pub events_total: usize,
}

/// Live events retained per stage in the pipeline strip.
pub(super) const MAX_STAGE_EVENTS: usize = 24;

/// One run event as shown in a stage's live strip.
pub(super) struct StageEvent {
    pub seq: i64,
    pub label: String,
    pub detail: String,
    pub time: String,
    pub tone: &'static str,
}

impl StageEvent {
    fn new(event: &RunEvent) -> Self {
        let (label, tone): (String, &'static str) = match event.event_type.as_str() {
            "TaskClaimed" => ("Claimed".into(), "run"),
            "StepCompleted" => ("Completed".into(), "ok"),
            "TaskFailed" => ("Failed".into(), "bad"),
            "TaskRetryScheduled" => ("Retry scheduled".into(), "warn"),
            "TaskRetryPromoted" => ("Retry promoted".into(), "warn"),
            "TaskLeaseExpired" => ("Lease expired".into(), "bad"),
            "TaskOutcomeUnknown" => ("Outcome unknown".into(), "bad"),
            "ApprovalRequested" => ("Approval requested".into(), "run"),
            "ApprovalGranted" => ("Approved".into(), "ok"),
            "ApprovalRejected" => ("Rejected".into(), "bad"),
            "ApprovalTimedOut" => ("Approval timed out".into(), "warn"),
            "RunCreated" => ("Run created".into(), "run"),
            "RunCompleted" => ("Run completed".into(), "ok"),
            "RunTimedOut" => ("Run timed out".into(), "bad"),
            "ArtifactCreated" => ("Artifact".into(), "run"),
            other => (other.to_owned(), "run"),
        };
        // First human-readable payload field wins; ids/hashes stay out of the strip.
        let detail = [
            "message",
            "error_code",
            "reason",
            "status",
            "task_status",
            "action",
        ]
        .iter()
        .find_map(|key| {
            event
                .payload_json
                .get(*key)
                .and_then(serde_json::Value::as_str)
        })
        .filter(|value| !value.trim().is_empty())
        .map(|value| value.chars().take(48).collect())
        .unwrap_or_default();
        Self {
            seq: event.seq,
            label,
            detail,
            time: event.created_at.format("%H:%M:%S").to_string(),
            tone,
        }
    }
}

/// Maps each event to its stage: payload `state_name`, else the task's
/// stage, else run-level fallbacks (`RunCreated` → first stage, terminal
/// run events → last visited stage, approvals → the gate). Events that
/// match no stage stay out of the strip (the run detail keeps the full log).
fn attach_events(stages: &mut [Stage], task_stage: &HashMap<TaskId, &str>, events: &[RunEvent]) {
    if stages.is_empty() {
        return;
    }
    let gate = stages.iter().position(|stage| stage.icon == "approval");
    let last_active = stages
        .iter()
        .rposition(|stage| stage.visits > 0)
        .unwrap_or(stages.len() - 1);
    let by_name = |name: &str| stages.iter().position(|stage| stage.name == name);
    let mut buckets: Vec<Vec<StageEvent>> = stages.iter().map(|_| Vec::new()).collect();
    for event in events {
        let index = event
            .payload_json
            .get("state_name")
            .and_then(serde_json::Value::as_str)
            .and_then(&by_name)
            .or_else(|| {
                event
                    .task_id
                    .as_ref()
                    .and_then(|task_id| task_stage.get(task_id).copied())
                    .and_then(&by_name)
            })
            .or_else(|| match event.event_type.as_str() {
                "RunCreated" => Some(0),
                "RunCompleted" | "RunTimedOut" => Some(last_active),
                kind if kind.starts_with("Approval") => gate,
                _ => None,
            });
        if let Some(bucket) = index.and_then(|index| buckets.get_mut(index)) {
            bucket.push(StageEvent::new(event));
        }
    }
    for (stage, bucket) in stages.iter_mut().zip(buckets) {
        stage.events_total = bucket.len();
        let keep_from = bucket.len().saturating_sub(MAX_STAGE_EVENTS);
        stage.events = bucket.into_iter().skip(keep_from).collect();
    }
}

impl Pipeline {
    pub(super) fn new(run: &WorkflowRun, tasks: &[WorkflowTask], events: &[RunEvent]) -> Self {
        let id = run.id.to_string();
        // A historical definition may no longer validate. Keep the task history accessible.
        let mut stages = match factory_dsl::parse_and_validate(&run.workflow_yaml) {
            Ok(def) => stages(
                &def,
                tasks.iter().map(|t| (t.state_name.as_str(), t.status)),
            ),
            Err(_) => Vec::new(),
        };
        let task_stage: HashMap<TaskId, &str> = tasks
            .iter()
            .map(|task| (task.id, task.state_name.as_str()))
            .collect();
        attach_events(&mut stages, &task_stage, events);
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
            events: Vec::new(),
            events_total: 0,
        });
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{TimeZone, Utc};
    use factory_core::ids::RunId;
    use uuid::Uuid;

    fn event(
        seq: i64,
        task_id: Option<TaskId>,
        event_type: &str,
        payload: serde_json::Value,
    ) -> RunEvent {
        RunEvent {
            seq,
            run_id: RunId::from_uuid(Uuid::from_u128(1)),
            task_id,
            event_type: event_type.to_owned(),
            payload_json: payload,
            created_at: Utc.timestamp_opt(0, 0).unwrap(),
        }
    }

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
    fn events_map_to_stages_by_task_payload_and_run_fallbacks() {
        let def = factory_dsl::parse_and_validate(include_str!(
            "../../../../examples/walking-skeleton.yaml"
        ))
        .unwrap();
        let mut line = stages(
            &def,
            [
                ("DraftPlan", TaskStatus::Running),
                ("WaitForApproval", TaskStatus::WaitingApproval),
            ]
            .into_iter(),
        );
        let plan_task = TaskId::from_uuid(Uuid::from_u128(2));
        let gate_task = TaskId::from_uuid(Uuid::from_u128(3));
        let task_stage: HashMap<TaskId, &str> =
            HashMap::from([(plan_task, "DraftPlan"), (gate_task, "WaitForApproval")]);
        let events = vec![
            event(1, Some(plan_task), "RunCreated", serde_json::json!({})),
            event(
                2,
                Some(plan_task),
                "TaskClaimed",
                serde_json::json!({ "state_name": "DraftPlan", "worker_id": "w1" }),
            ),
            event(
                3,
                Some(plan_task),
                "StepCompleted",
                serde_json::json!({ "state_name": "DraftPlan" }),
            ),
            event(
                4,
                Some(gate_task),
                "ApprovalRequested",
                serde_json::json!({ "approval_id": "a1" }),
            ),
            event(
                5,
                None,
                "TaskFailed",
                serde_json::json!({ "message": "boom", "error_code": "E_BOOM" }),
            ),
            event(6, None, "RunTimedOut", serde_json::json!({})),
        ];
        attach_events(&mut line, &task_stage, &events);

        let by_name = |name: &str| line.iter().find(|s| s.name == name).unwrap();
        let plan = by_name("DraftPlan");
        assert_eq!(
            plan.events
                .iter()
                .map(|e| e.label.as_str())
                .collect::<Vec<_>>(),
            ["Run created", "Claimed", "Completed"]
        );
        assert_eq!(plan.events[1].detail, "");
        assert_eq!(plan.events[2].tone, "ok");
        let gate = by_name("WaitForApproval");
        assert_eq!(
            gate.events
                .iter()
                .map(|e| e.label.as_str())
                .collect::<Vec<_>>(),
            ["Approval requested", "Run timed out"]
        );
        // RunTimedOut has no task: lands on the last visited stage (the gate).
        assert_eq!(gate.events.last().unwrap().tone, "bad");
        // Unmapped (no task, no state_name, not a run fallback) stays out.
        assert_eq!(
            line.iter().map(|s| s.events_total).sum::<usize>(),
            events.len() - 1
        );

        let failed = StageEvent::new(&events[4]);
        assert_eq!(failed.label, "Failed");
        assert_eq!(failed.detail, "boom");
        assert_eq!(failed.tone, "bad");
    }

    #[test]
    fn stage_event_strip_keeps_latest_and_counts_total() {
        let def = factory_dsl::parse_and_validate(include_str!(
            "../../../../examples/walking-skeleton.yaml"
        ))
        .unwrap();
        let mut line = stages(&def, std::iter::empty());
        let task = TaskId::from_uuid(Uuid::from_u128(9));
        let task_stage: HashMap<TaskId, &str> = HashMap::from([(task, "Implement")]);
        let events: Vec<RunEvent> = (1..=30)
            .map(|seq| event(seq, Some(task), "TaskClaimed", serde_json::json!({})))
            .collect();
        attach_events(&mut line, &task_stage, &events);
        let implement = line.iter().find(|s| s.name == "Implement").unwrap();
        assert_eq!(implement.events_total, 30);
        assert_eq!(implement.events.len(), MAX_STAGE_EVENTS);
        assert_eq!(implement.events.first().unwrap().seq, 7);
        assert_eq!(implement.events.last().unwrap().seq, 30);
    }

    #[test]
    fn gate_loop_shows_latest_visit_and_unvisited_successors() {
        let def = factory_dsl::parse_and_validate(include_str!(
            "../../../../examples/walking-skeleton.yaml"
        ))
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
