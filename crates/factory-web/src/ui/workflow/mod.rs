mod edges;
mod grid;
mod layout;
mod routing;
#[cfg(test)]
mod tests;

use factory_core::ids::TaskId;
use factory_core::model::{
    RunEvent, RunEventKind, RunStatus, TaskStatus, WorkflowRun, WorkflowTask,
};
use factory_dsl::WorkflowDef;
use std::collections::HashMap;

use layout::{GraphLayout, RenderMode, build_graph};

#[derive(Clone)]
pub(super) struct Status {
    pub class: &'static str,
    pub label: &'static str,
}

impl Status {
    pub(super) fn new(class: &'static str, label: &'static str) -> Self {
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
    pub edges: Vec<GraphEdge>,
    pub canvas_width: i32,
    pub canvas_height: i32,
    pub grad_id: String,
}

pub(super) struct Stage {
    pub name: String,
    pub kind: &'static str,
    pub icon: &'static str,
    pub sublabel: String,
    pub status: Status,
    pub visits: usize,
    pub is_start: bool,
    pub is_terminal: bool,
    pub expanded: bool,
    pub x: i32,
    pub y: i32,
    pub width: i32,
    pub height: i32,
    /// Latest live events for this stage, oldest first, capped at
    /// `MAX_STAGE_EVENTS`; `events_total` keeps the full count so the
    /// strip can collapse the hidden prefix as "+N earlier".
    pub events: Vec<StageEvent>,
    pub events_total: usize,
}

pub(super) struct GraphEdge {
    pub from: String,
    pub to: String,
    pub label: String,
    pub tooltip: String,
    pub is_back: bool,
    pub is_catch: bool,
    pub traversals: usize,
    pub state_class: &'static str,
    pub marker_id: &'static str,
    pub path_d: String,
    pub label_x: i32,
    pub label_y: i32,
    pub active_glow_class: &'static str,
    pub anim_period_ms: u32,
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
    pub(super) fn new(event: &RunEvent) -> Self {
        // The tone of a terminal event comes from its final status, not
        // from the kind: a failed run must never render as a green
        // "Run completed".
        let (label, tone): (String, &'static str) = match event.event_type {
            RunEventKind::TaskClaimed => ("Claimed".into(), "run"),
            RunEventKind::StepCompleted => ("Completed".into(), "ok"),
            RunEventKind::TaskFailed => ("Failed".into(), "bad"),
            RunEventKind::TaskRetryScheduled => ("Retry scheduled".into(), "warn"),
            RunEventKind::TaskRetryPromoted => ("Retry promoted".into(), "warn"),
            RunEventKind::TaskLeaseExpired => ("Lease expired".into(), "bad"),
            RunEventKind::TaskOutcomeUnknown => ("Outcome unknown".into(), "bad"),
            RunEventKind::TaskQuarantined => ("Quarantined".into(), "bad"),
            RunEventKind::ApprovalRequested => ("Approval requested".into(), "run"),
            RunEventKind::ApprovalGranted => ("Approved".into(), "ok"),
            RunEventKind::ApprovalRejected => ("Rejected".into(), "bad"),
            RunEventKind::ApprovalTimedOut => ("Approval timed out".into(), "warn"),
            RunEventKind::RunCreated => ("Run created".into(), "run"),
            RunEventKind::RunCompleted => match event
                .payload_json
                .get("status")
                .and_then(serde_json::Value::as_str)
            {
                Some("succeeded") => ("Run completed".into(), "ok"),
                Some("failed") => ("Run failed".into(), "bad"),
                Some("cancelled") => ("Run cancelled".into(), "bad"),
                Some("timed_out") => ("Run timed out".into(), "bad"),
                _ => ("Run completed".into(), "run"),
            },
            RunEventKind::RunTimedOut => ("Run timed out".into(), "bad"),
            RunEventKind::ArtifactCreated => ("Artifact".into(), "run"),
            RunEventKind::AttemptStarted => ("Attempt started".into(), "run"),
            RunEventKind::SpendRecorded => ("Spend recorded".into(), "run"),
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
        .map_or_default(|value| value.chars().take(48).collect());
        Self {
            seq: event.seq,
            label,
            detail,
            time: event.created_at.format("%H:%M:%S").to_string(),
            tone,
        }
    }
}

fn by_name(stages: &[Stage], name: &str) -> Option<usize> {
    stages.iter().position(|stage| stage.name == name)
}

/// The stage the newest event with stage attribution names, if any.
fn stage_of_last_event(
    stages: &[Stage],
    task_stage: &HashMap<TaskId, &str>,
    events: &[RunEvent],
) -> Option<usize> {
    events.iter().rev().find_map(|event| {
        event
            .payload_json
            .get("state_name")
            .and_then(serde_json::Value::as_str)
            .and_then(|name| by_name(stages, name))
            .or_else(|| {
                event
                    .task_id
                    .as_ref()
                    .and_then(|task_id| task_stage.get(task_id).copied())
                    .and_then(|name| by_name(stages, name))
            })
    })
}

/// Maps each event to its stage: payload `state_name`, else the task's
/// stage, else run-level fallbacks (`RunCreated` → first stage, terminal
/// run events → last visited stage, approvals → the gate). Events that
/// match no stage stay out of the strip (the run detail keeps the full log).
///
/// "Last visited" follows the event history, not layout order: a workflow
/// that loops back must not re-attribute a timeout in `Implement` to a
/// `Review` that happens to sit later in the layout.
pub(super) fn attach_events(
    stages: &mut [Stage],
    task_stage: &HashMap<TaskId, &str>,
    events: &[RunEvent],
) {
    if stages.is_empty() {
        return;
    }
    let gate = stages.iter().position(|stage| stage.icon == "approval");
    let last_active = stage_of_last_event(stages, task_stage, events).unwrap_or_else(|| {
        stages
            .iter()
            .rposition(|stage| stage.visits > 0)
            .unwrap_or(stages.len() - 1)
    });
    let mut buckets: Vec<Vec<StageEvent>> = stages.iter().map(|_| Vec::new()).collect();
    for event in events {
        let index = event
            .payload_json
            .get("state_name")
            .and_then(serde_json::Value::as_str)
            .and_then(|name| by_name(stages, name))
            .or_else(|| {
                event
                    .task_id
                    .as_ref()
                    .and_then(|task_id| task_stage.get(task_id).copied())
                    .and_then(|name| by_name(stages, name))
            })
            .or_else(|| match event.event_type {
                RunEventKind::RunCreated => Some(0),
                kind if kind.is_terminal() => Some(last_active),
                RunEventKind::ApprovalRequested
                | RunEventKind::ApprovalGranted
                | RunEventKind::ApprovalRejected
                | RunEventKind::ApprovalTimedOut => gate,
                RunEventKind::RunCompleted
                | RunEventKind::RunTimedOut
                | RunEventKind::TaskClaimed
                | RunEventKind::TaskFailed
                | RunEventKind::TaskRetryScheduled
                | RunEventKind::TaskRetryPromoted
                | RunEventKind::TaskLeaseExpired
                | RunEventKind::TaskOutcomeUnknown
                | RunEventKind::TaskQuarantined
                | RunEventKind::ArtifactCreated
                | RunEventKind::AttemptStarted
                | RunEventKind::SpendRecorded
                | RunEventKind::StepCompleted => None,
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
    #[must_use]
    pub(super) fn new(run: &WorkflowRun, tasks: &[WorkflowTask], events: &[RunEvent]) -> Self {
        let id = run.id.to_string();
        let display_id: String = id.chars().take(13).collect();
        let grad_id = format!("fsmGrad-{}", id.chars().take(8).collect::<String>());
        // A historical definition may no longer validate. Keep the task history accessible.
        let mut graph = match factory_dsl::parse_and_validate_existing(&run.workflow_yaml) {
            Ok(def) => {
                let history: Vec<(&str, TaskStatus)> = tasks
                    .iter()
                    .map(|t| (t.state_name.as_str(), t.status))
                    .collect();
                build_graph(&def, &history, RenderMode::Live)
            }
            Err(_) => GraphLayout::empty(),
        };
        let task_stage: HashMap<TaskId, &str> = tasks
            .iter()
            .map(|task| (task.id, task.state_name.as_str()))
            .collect();
        attach_events(&mut graph.stages, &task_stage, events);
        Self {
            id,
            display_id,
            workflow_name: run.workflow_name.clone(),
            status: Status::run(&run.status),
            stages: graph.stages,
            edges: graph.edges,
            canvas_width: graph.canvas_width,
            canvas_height: graph.canvas_height,
            grad_id,
        }
    }

    #[must_use]
    pub(super) fn preview(def: &WorkflowDef) -> Self {
        let graph = build_graph(def, &[], RenderMode::Preview);
        Self {
            id: String::new(),
            display_id: String::new(),
            workflow_name: def.name.clone(),
            status: Status::new("preview", "Ready"),
            stages: graph.stages,
            edges: graph.edges,
            canvas_width: graph.canvas_width,
            canvas_height: graph.canvas_height,
            grad_id: "fsmGrad-preview".to_owned(),
        }
    }
}

#[must_use]
pub(super) fn preview_pipeline(def: &WorkflowDef) -> Pipeline {
    Pipeline::preview(def)
}
