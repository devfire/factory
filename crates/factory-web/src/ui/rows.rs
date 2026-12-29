//! Template row types for run/task/event/artifact tables in the Web UI,
//! plus the choice-decision summary rendered on task rows.

use factory_core::model::{
    ArtifactSummary, RunEvent, RunEventKind, RunSummary, TaskAttempt, WorkflowTask,
};
use factory_dsl::{ChoiceCondition, ChoiceState, StateDef, WorkflowDef};

use super::common::fmt_ts;
use super::task_logs::{
    MAX_UI_EVENT_PREVIEW_BYTES, MAX_UI_TASK_EVENTS, MAX_UI_TASK_JSON_PREVIEW_BYTES, PreviewBlock,
};
use super::workflow::Status;

pub(super) struct RunRow {
    pub(super) id: String,
    pub(super) display_id: String,
    pub(super) workflow_name: String,
    /// Saved workflow detail (`/ui/workflows/{guid}`), or the read-only
    /// snapshot view for inline runs without a saved workflow.
    pub(super) workflow_href: String,
    pub(super) status: Status,
    pub(super) cost_usd: String,
    pub(super) created: String,
}

impl From<&RunSummary> for RunRow {
    fn from(run: &RunSummary) -> Self {
        let id = run.id.to_string();
        Self {
            display_id: id.chars().take(13).collect(),
            id,
            workflow_name: run.workflow_name.clone(),
            workflow_href: match run.workflow_id {
                Some(workflow_id) => format!("/ui/workflows/{workflow_id}"),
                None => format!("/ui/workflows/snapshots/{}", run.workflow_sha256),
            },
            status: Status::run(&run.status),
            cost_usd: run.cost_usd.to_string(),
            created: fmt_ts(run.created_at),
        }
    }
}

pub(super) struct TaskRow {
    pub(super) id: String,
    pub(super) state_name: String,
    pub(super) visit_index: u32,
    pub(super) status: Status,
    pub(super) lease_owner: String,
    pub(super) exit_code: String,
    pub(super) cost_usd: String,
    pub(super) input_json: PreviewBlock,
    pub(super) output_json: Option<PreviewBlock>,
    pub(super) decision: Option<String>,
    pub(super) events: Vec<EventRow>,
    pub(super) artifacts: Vec<ArtifactRow>,
}

pub(super) struct StepRow {
    pub(super) name: String,
    pub(super) status: Status,
    pub(super) tasks: Vec<TaskRow>,
}

pub(super) struct EventRow {
    pub(super) seq: i64,
    pub(super) event_type: String,
    pub(super) created_at: String,
    pub(super) message: String,
    pub(super) payload_json: PreviewBlock,
    pub(super) is_error: bool,
}

pub(super) struct ArtifactRow {
    pub(super) id: String,
    pub(super) logical_path: String,
    pub(super) content_type: String,
    pub(super) sha256: String,
    pub(super) size_bytes: u64,
}

fn condition_variables<'a>(condition: &'a ChoiceCondition, variables: &mut Vec<&'a str>) {
    match condition {
        ChoiceCondition::And(children) | ChoiceCondition::Or(children) => {
            for child in children {
                condition_variables(child, variables);
            }
        }
        ChoiceCondition::Not(inner) => condition_variables(inner, variables),
        ChoiceCondition::StringEquals { variable, .. }
        | ChoiceCondition::NumericEquals { variable, .. }
        | ChoiceCondition::NumericLessThan { variable, .. }
        | ChoiceCondition::NumericGreaterThan { variable, .. }
        | ChoiceCondition::BooleanEquals { variable, .. }
        | ChoiceCondition::IsPresent { variable, .. } => variables.push(variable),
    }
}

fn decision_summary(
    state: &str,
    visit: u32,
    input: &serde_json::Value,
    choice: &ChoiceState,
) -> String {
    let mut context = input.clone();
    if let Some(object) = context.as_object_mut() {
        object.insert("visit_index".to_owned(), serde_json::json!(visit));
    }
    let evaluations = choice
        .choices
        .iter()
        .map(|rule| factory_dsl::eval_condition(state, &rule.condition, &context, 1))
        .collect::<Result<Vec<_>, _>>();
    let selection = match evaluations {
        Ok(values) => match values.iter().position(|matched| *matched) {
            Some(index) => choice.choices.get(index).map_or_else(
                || "Matched choice has no target".to_owned(),
                |rule| format!("Choice {} matched → {}", index + 1, rule.next),
            ),
            None => choice.default.as_ref().map_or_else(
                || "No condition matched and no default is configured".to_owned(),
                |target| format!("No condition matched; default → {target}"),
            ),
        },
        Err(error) => return format!("Choice evaluation failed: {error}"),
    };
    let mut variables = Vec::new();
    for rule in &choice.choices {
        condition_variables(&rule.condition, &mut variables);
    }
    variables.sort_unstable();
    variables.dedup();
    let values = variables
        .into_iter()
        .map(|variable| {
            let actual = factory_dsl::resolve_path(&context, variable)
                .map_or_else(|| "missing".to_owned(), std::string::ToString::to_string);
            format!("{variable} = {actual}")
        })
        .collect::<Vec<_>>()
        .join("; ");
    if values.is_empty() {
        selection
    } else {
        format!("{selection}. Inputs: {values}")
    }
}

impl TaskRow {
    pub(super) fn new(
        task: WorkflowTask,
        events: &[RunEvent],
        artifacts: &[ArtifactSummary],
        task_attempts: &[TaskAttempt],
        definition: Option<&WorkflowDef>,
    ) -> Self {
        let latest_attempt = task_attempts.iter().max_by_key(|a| a.attempt_number);
        let exit_code = latest_attempt
            .and_then(|a| a.exit_code)
            .map_or_else(String::new, |c| c.to_string());
        let cost_usd = latest_attempt
            .and_then(|a| a.cost_usd)
            .map_or_else(String::new, |c| c.to_string());
        let state_name = task.state_name.to_string();
        let decision = definition
            .and_then(|def| def.states.get(task.state_name.as_str()))
            .and_then(|state| match state {
                StateDef::Choice(choice) => Some(decision_summary(
                    task.state_name.as_str(),
                    task.visit_index,
                    &task.input_json,
                    choice,
                )),
                StateDef::Task(_)
                | StateDef::WaitForApproval(_)
                | StateDef::Pass(_)
                | StateDef::Succeed(_)
                | StateDef::Fail(_) => None,
            });
        let mut task_events: Vec<&RunEvent> = events
            .iter()
            .filter(|event| event.task_id.as_ref() == Some(&task.id))
            .collect();
        if task_events.len() > MAX_UI_TASK_EVENTS {
            let start = task_events.len() - MAX_UI_TASK_EVENTS;
            task_events.drain(..start);
        }
        let task_events = task_events.into_iter().map(EventRow::from).collect();
        let task_artifacts = artifacts
            .iter()
            .filter(|artifact| artifact.task_id == task.id)
            .map(ArtifactRow::from)
            .collect();
        Self {
            id: task.id.to_string(),
            state_name,
            visit_index: task.visit_index,
            status: Status::task(task.status),
            lease_owner: task.lease_owner.map_or_else(String::new, |w| w.to_string()),
            exit_code,
            cost_usd,
            input_json: PreviewBlock::from_json(&task.input_json, MAX_UI_TASK_JSON_PREVIEW_BYTES),
            output_json: task
                .output_json
                .as_ref()
                .map(|v| PreviewBlock::from_json(v, MAX_UI_TASK_JSON_PREVIEW_BYTES)),
            decision,
            events: task_events,
            artifacts: task_artifacts,
        }
    }
}

impl From<&RunEvent> for EventRow {
    fn from(event: &RunEvent) -> Self {
        Self {
            seq: event.seq,
            event_type: event.event_type.as_str().to_owned(),
            created_at: event.created_at.to_rfc3339(),
            message: event
                .payload_json
                .get("message")
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            payload_json: PreviewBlock::from_json(&event.payload_json, MAX_UI_EVENT_PREVIEW_BYTES),
            is_error: matches!(
                event.event_type,
                RunEventKind::TaskFailed
                    | RunEventKind::TaskRetryScheduled
                    | RunEventKind::TaskLeaseExpired
                    | RunEventKind::TaskOutcomeUnknown
                    | RunEventKind::TaskQuarantined
            ),
        }
    }
}

impl From<&ArtifactSummary> for ArtifactRow {
    fn from(artifact: &ArtifactSummary) -> Self {
        Self {
            id: artifact.id.to_string(),
            logical_path: artifact.logical_path.as_str(),
            content_type: artifact.content_type.clone(),
            sha256: artifact.sha256.as_str().to_owned(),
            size_bytes: artifact.size_bytes,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use factory_core::ids::{LeaseEpoch, RunId, StateName, TaskId};
    use factory_core::model::{IdempotencyPolicy, TaskStatus};
    use factory_dsl::ChoiceState;

    #[test]
    fn decision_summary_explains_matched_rules_and_default_fallthrough() {
        let choice: ChoiceState = serde_json::from_value(serde_json::json!({
            "choices": [{
                "condition": {
                    "string_equals": {
                        "variable": "$.structured_output.verdict",
                        "value": "approved"
                    }
                },
                "next": "ApprovePlan"
            }, {
                "condition": {
                    "and": [
                        {
                            "string_equals": {
                                "variable": "$.structured_output.verdict",
                                "value": "changes_requested"
                            }
                        },
                        {
                            "numeric_less_than": {
                                "variable": "$.visit_index",
                                "value": 3
                            }
                        }
                    ]
                },
                "next": "PlanRevise"
            }],
            "default": "Escalate"
        }))
        .unwrap();
        let matched = decision_summary(
            "Decide",
            1,
            &serde_json::json!({"structured_output": {"verdict": "approved"}}),
            &choice,
        );
        assert!(matched.starts_with("Choice 1 matched → ApprovePlan"));
        assert!(matched.contains("$.structured_output.verdict = \"approved\""));

        let revise = decision_summary(
            "Decide",
            1,
            &serde_json::json!({"structured_output": {"verdict": "changes_requested"}}),
            &choice,
        );
        assert!(revise.starts_with("Choice 2 matched → PlanRevise"));

        let default = decision_summary(
            "Decide",
            1,
            &serde_json::json!({"structured_output": {}}),
            &choice,
        );
        assert!(default.starts_with("No condition matched; default → Escalate"));
        assert!(default.contains("$.structured_output.verdict = missing"));
        assert!(default.contains("$.visit_index = 1"));
    }

    #[test]
    fn each_visit_of_a_state_lists_only_its_own_events() {
        let now = chrono::Utc::now();
        let run_id = RunId::new();
        let visit = |visit_index| WorkflowTask {
            id: TaskId::new(),
            run_id,
            state_name: StateName::parse("Implement").unwrap(),
            visit_index,
            status: TaskStatus::Succeeded,
            idempotency_policy: IdempotencyPolicy::SafeToRepeat,
            input_revision_id: None,
            output_revision_id: None,
            input_json: serde_json::json!({}),
            output_json: None,
            lease_owner: None,
            lease_epoch: LeaseEpoch::from_i64(1),
            lease_expires_at: None,
            next_run_at: None,
            created_at: now,
            updated_at: now,
        };
        let (first, second) = (visit(1), visit(2));
        let claimed = |seq, task: &WorkflowTask| RunEvent {
            seq,
            run_id: task.run_id,
            task_id: Some(task.id),
            event_type: RunEventKind::TaskClaimed,
            payload_json: serde_json::json!({ "state_name": task.state_name.as_str() }),
            created_at: now,
        };
        let events = [claimed(1, &first), claimed(2, &second)];

        for (task, seq) in [(first, 1), (second, 2)] {
            let row = TaskRow::new(task, &events, &[], &[], None);
            let listed: Vec<i64> = row.events.iter().map(|event| event.seq).collect();
            assert_eq!(listed, [seq]);
        }
    }
}
