//! The run page's Events tab: each run event joined with the step, attempt
//! and artifact it refers to, so a row says what happened, not only its kind.

use std::collections::HashMap;

use chrono::{DateTime, TimeDelta, Utc};
use factory_core::ids::TaskId;
use factory_core::model::{
    ArtifactSummary, CostUsd, RunEvent, RunEventKind, TaskAttempt, WorkflowTask,
};
use serde_json::Value;

use super::common::MAX_UI_EVENTS;
use super::task_logs::{MAX_UI_EVENT_PREVIEW_BYTES, PreviewBlock, format_bytes};
use super::workflow::StageEvent;

/// Longest one-line summary shown on a collapsed row, in characters.
const MAX_SUMMARY_CHARS: usize = 160;

pub(super) struct TimelineRow {
    pub(super) seq: i64,
    pub(super) label: String,
    pub(super) tone: &'static str,
    pub(super) step: Option<StepRef>,
    pub(super) summary: String,
    pub(super) time: String,
    pub(super) timestamp: String,
    /// Time since the previous event; empty on the run's first one.
    pub(super) gap: String,
    pub(super) facts: Vec<Fact>,
    pub(super) artifact: Option<ArtifactLink>,
    pub(super) payload: PreviewBlock,
}

pub(super) struct StepRef {
    pub(super) name: String,
    pub(super) visit: u32,
}

pub(super) struct Fact {
    pub(super) label: &'static str,
    pub(super) value: String,
}

pub(super) struct ArtifactLink {
    pub(super) id: String,
    pub(super) path: String,
}

/// What the events of one run refer to.
pub(super) struct TimelineSources<'a> {
    pub(super) events: &'a [RunEvent],
    pub(super) tasks: &'a [WorkflowTask],
    pub(super) attempts: &'a [TaskAttempt],
    pub(super) artifacts: &'a [ArtifactSummary],
    pub(super) run_started_at: DateTime<Utc>,
}

/// How many of a run's events [`timeline`] leaves out: everything
/// before the most recent [`MAX_UI_EVENTS`], so the page can say so
/// instead of starting mid-run in silence.
pub(super) fn hidden_events(total: usize) -> usize {
    let window = usize::try_from(MAX_UI_EVENTS).unwrap_or(usize::MAX);
    total.saturating_sub(window)
}

/// Rows for the most recent [`MAX_UI_EVENTS`] events, oldest first.
pub(super) fn timeline(sources: &TimelineSources<'_>) -> Vec<TimelineRow> {
    let tasks: HashMap<TaskId, &WorkflowTask> =
        sources.tasks.iter().map(|task| (task.id, task)).collect();
    let start = hidden_events(sources.events.len());
    sources
        .events
        .iter()
        .enumerate()
        .skip(start)
        .map(|(index, event)| row(sources, &tasks, index, event))
        .collect()
}

fn row(
    sources: &TimelineSources<'_>,
    tasks: &HashMap<TaskId, &WorkflowTask>,
    index: usize,
    event: &RunEvent,
) -> TimelineRow {
    let StageEvent {
        seq, label, tone, ..
    } = StageEvent::new(event);
    let step = event
        .task_id
        .and_then(|id| tasks.get(&id))
        .map(|task| StepRef {
            name: task.state_name.to_string(),
            visit: task.visit_index,
        });
    let previous = index.checked_sub(1).and_then(|i| sources.events.get(i));
    let gap = previous.map_or_else(String::new, |previous| {
        format!("+{}", fmt_duration(event.created_at - previous.created_at))
    });

    let artifact = referenced_artifact(sources.artifacts, event);
    let mut facts = vec![
        Fact {
            label: "Kind",
            value: event.event_type.as_str().to_owned(),
        },
        Fact {
            label: "Since run start",
            value: fmt_duration(event.created_at - sources.run_started_at),
        },
    ];
    if let Some(task_id) = event.task_id {
        facts.push(Fact {
            label: "Task",
            value: task_id.to_string(),
        });
    }
    if let Some(artifact) = artifact {
        facts.push(Fact {
            label: "Content type",
            value: artifact.content_type.clone(),
        });
        facts.push(Fact {
            label: "SHA-256",
            value: artifact.sha256.as_str().to_owned(),
        });
    }

    TimelineRow {
        seq,
        label,
        tone,
        step,
        summary: one_line(summarize(sources, index, event, artifact)),
        time: event.created_at.format("%H:%M:%S%.3f").to_string(),
        timestamp: event.created_at.to_rfc3339(),
        gap,
        facts,
        artifact: artifact.map(|artifact| ArtifactLink {
            id: artifact.id.to_string(),
            path: artifact.logical_path.as_str(),
        }),
        payload: PreviewBlock::from_json(&event.payload_json, MAX_UI_EVENT_PREVIEW_BYTES),
    }
}

/// The stored artifact an `ArtifactCreated` event announces.
fn referenced_artifact<'a>(
    artifacts: &'a [ArtifactSummary],
    event: &RunEvent,
) -> Option<&'a ArtifactSummary> {
    let id = text(event, "artifact_id")?;
    artifacts
        .iter()
        .find(|artifact| artifact.id.to_string() == id)
}

/// What happened, in one line; empty when the label already says it all.
fn summarize(
    sources: &TimelineSources<'_>,
    index: usize,
    event: &RunEvent,
    artifact: Option<&ArtifactSummary>,
) -> String {
    match event.event_type {
        RunEventKind::RunCreated => {
            text(event, "workflow_name").map_or_else(String::new, |name| format!("Workflow {name}"))
        }
        RunEventKind::RunCompleted => text(event, "cancelled_by")
            .map_or_else(|| failure(event), |who| format!("Cancelled by {who}")),
        RunEventKind::RunTimedOut => {
            text(event, "reason").map_or_else(String::new, |reason| reason.replace('_', " "))
        }
        RunEventKind::TaskClaimed => text(event, "worker_id")
            .map_or_else(String::new, |worker| format!("Picked up by {worker}")),
        RunEventKind::TaskFailed => failure(event),
        RunEventKind::TaskRetryScheduled => retry(event),
        RunEventKind::TaskRetryPromoted => "Back in the queue".to_owned(),
        RunEventKind::TaskLeaseExpired => "Worker stopped responding; step requeued".to_owned(),
        RunEventKind::TaskOutcomeUnknown => {
            "Worker stopped responding; the step is not safe to repeat".to_owned()
        }
        RunEventKind::TaskQuarantined => text(event, "error").unwrap_or_default().to_owned(),
        RunEventKind::ApprovalRequested => text(event, "plan_sha256")
            .map_or_else(String::new, |sha| {
                format!("Plan {}", sha.chars().take(12).collect::<String>())
            }),
        RunEventKind::ApprovalRejected => decision_summary(event, "approval_feedback"),
        RunEventKind::ApprovalGranted => decision_summary(event, "approval_comment"),
        RunEventKind::ApprovalTimedOut => String::new(),
        RunEventKind::ArtifactCreated => artifact.map_or_else(
            || text(event, "logical_path").unwrap_or_default().to_owned(),
            |artifact| {
                format!(
                    "{} · {}",
                    artifact.logical_path.as_str(),
                    format_bytes(artifact.size_bytes)
                )
            },
        ),
        RunEventKind::AttemptStarted => attempt(sources.attempts, event),
        RunEventKind::SpendRecorded => event
            .payload_json
            .get("cost_usd_micros")
            .and_then(Value::as_i64)
            .and_then(|micros| CostUsd::try_from_micros(micros).ok())
            .map_or_else(String::new, |cost| format!("${cost}")),
        RunEventKind::StepCompleted => sources
            .events
            .iter()
            .take(index)
            .rev()
            .find(|earlier| {
                earlier.event_type == RunEventKind::TaskClaimed && earlier.task_id == event.task_id
            })
            .map_or_else(String::new, |claimed| {
                format!(
                    "Took {}",
                    fmt_duration(event.created_at - claimed.created_at)
                )
            }),
    }
}

fn text<'a>(event: &'a RunEvent, key: &str) -> Option<&'a str> {
    event
        .payload_json
        .get(key)
        .and_then(Value::as_str)
        .filter(|value| !value.trim().is_empty())
}

/// "by {reviewer} · {feedback}" for an approval decision event; whichever
/// part the payload carries. The store writes both since #471, older
/// events only the reviewer.
fn decision_summary(event: &RunEvent, feedback_key: &str) -> String {
    let reviewer = text(event, "reviewer").map(|who| format!("by {who}"));
    let feedback = text(event, feedback_key).map(str::to_owned);
    reviewer
        .into_iter()
        .chain(feedback)
        .collect::<Vec<_>>()
        .join(" · ")
}

fn failure(event: &RunEvent) -> String {
    [text(event, "error_code"), text(event, "message")]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
        .join(": ")
}

fn retry(event: &RunEvent) -> String {
    let next = text(event, "next_run_at")
        .and_then(|at| DateTime::parse_from_rfc3339(at).ok())
        .map(|at| {
            format!(
                "Next attempt at {}",
                at.with_timezone(&Utc).format("%H:%M:%S")
            )
        });
    let why = failure(event);
    next.into_iter()
        .chain((!why.is_empty()).then_some(why))
        .collect::<Vec<_>>()
        .join(" · ")
}

/// The attempt's number and, as far as it has got, its outcome.
fn attempt(attempts: &[TaskAttempt], event: &RunEvent) -> String {
    let found = text(event, "attempt_id")
        .and_then(|id| attempts.iter().find(|attempt| attempt.id.to_string() == id));
    let Some(found) = found else {
        return event
            .payload_json
            .get("attempt_number")
            .and_then(Value::as_u64)
            .map_or_else(String::new, |number| format!("Attempt {number}"));
    };
    let mut parts = vec![
        format!("Attempt {}", found.attempt_number),
        found.status.as_db_str().replace('_', " "),
    ];
    if let Some(finished_at) = found.finished_at {
        parts.push(fmt_duration(finished_at - found.started_at));
    }
    if let Some(code) = found.exit_code {
        parts.push(format!("exit {code}"));
    }
    if let Some(cost) = found.cost_usd {
        parts.push(format!("${cost}"));
    }
    if let Some(kind) = found.error_kind {
        parts.push(kind.as_db_str().to_owned());
    }
    parts.join(" · ")
}

fn one_line(summary: String) -> String {
    let summary = if summary.contains(char::is_control) {
        summary.replace(char::is_control, " ")
    } else {
        summary
    };
    match summary.char_indices().nth(MAX_SUMMARY_CHARS) {
        Some((end, _)) => format!("{}…", summary.get(..end).unwrap_or_default()),
        None => summary,
    }
}

/// Elapsed time at the precision a reader cares about. Clock skew between
/// writers can make a gap negative; it reads as zero.
fn fmt_duration(delta: TimeDelta) -> String {
    let millis = delta.num_milliseconds().max(0);
    let secs = millis / 1000;
    if millis < 1000 {
        format!("{millis} ms")
    } else if secs < 60 {
        format!("{secs}.{} s", millis % 1000 / 100)
    } else if secs < 3600 {
        format!("{} m {:02} s", secs / 60, secs % 60)
    } else {
        format!("{} h {:02} m", secs / 3600, secs % 3600 / 60)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use factory_core::ids::{AttemptId, ExternalExecutionId, RunId};
    use factory_core::model::AttemptStatus;

    fn event(
        seq: i64,
        task_id: TaskId,
        kind: RunEventKind,
        at: DateTime<Utc>,
        payload_json: Value,
    ) -> RunEvent {
        RunEvent {
            seq,
            run_id: RunId::new(),
            task_id: Some(task_id),
            event_type: kind,
            payload_json,
            created_at: at,
        }
    }

    #[test]
    fn rows_report_attempt_outcome_spend_and_step_duration() {
        let start = DateTime::from_timestamp(1_800_000_000, 0).unwrap();
        let task = TaskId::new();
        let attempt_id = AttemptId::new();
        let at = |millis| start + TimeDelta::milliseconds(millis);
        let events = [
            event(
                1,
                task,
                RunEventKind::TaskClaimed,
                at(0),
                serde_json::json!({ "worker_id": "w1" }),
            ),
            event(
                2,
                task,
                RunEventKind::AttemptStarted,
                at(10),
                serde_json::json!({ "attempt_id": attempt_id.as_uuid(), "attempt_number": 1 }),
            ),
            event(
                3,
                task,
                RunEventKind::SpendRecorded,
                at(21_670),
                serde_json::json!({ "cost_usd_micros": 12_300 }),
            ),
            event(
                4,
                task,
                RunEventKind::StepCompleted,
                at(21_700),
                serde_json::json!({}),
            ),
        ];
        let attempts = [TaskAttempt {
            id: attempt_id,
            task_id: task,
            attempt_number: 1,
            retry_attempt_number: 1,
            external_execution_id: ExternalExecutionId::fresh(),
            status: AttemptStatus::Completed,
            exit_code: Some(0),
            cost_usd: Some(CostUsd::try_from_micros(12_300).unwrap()),
            error_kind: None,
            started_at: at(10),
            finished_at: Some(at(21_660)),
        }];

        let rows = timeline(&TimelineSources {
            events: &events,
            tasks: &[],
            attempts: &attempts,
            artifacts: &[],
            run_started_at: start,
        });

        let summaries: Vec<_> = rows.iter().map(|row| row.summary.as_str()).collect();
        assert_eq!(
            summaries,
            [
                "Picked up by w1",
                "Attempt 1 · completed · 21.6 s · exit 0 · $0.0123",
                "$0.0123",
                "Took 21.7 s",
            ]
        );
        let gaps: Vec<_> = rows.iter().map(|row| row.gap.as_str()).collect();
        assert_eq!(gaps, ["", "+10 ms", "+21.6 s", "+30 ms"]);
    }

    #[test]
    fn failed_run_completed_row_summarizes_error_code_and_message() {
        let start = DateTime::from_timestamp(1_800_000_000, 0).unwrap();
        let events = [event(
            1,
            TaskId::new(),
            RunEventKind::RunCompleted,
            start,
            serde_json::json!({
                "status": "failed",
                "error_code": "BudgetExceeded",
                "message": "max_cost_usd exceeded ($1.10 / $1.00)",
            }),
        )];
        let rows = timeline(&TimelineSources {
            events: &events,
            tasks: &[],
            attempts: &[],
            artifacts: &[],
            run_started_at: start,
        });
        assert_eq!(
            rows[0].summary,
            "BudgetExceeded: max_cost_usd exceeded ($1.10 / $1.00)"
        );
    }

    #[test]
    fn approval_decisions_show_reviewer_and_feedback_from_the_real_payload() {
        let start = DateTime::from_timestamp(1_800_000_000, 0).unwrap();
        let task = TaskId::new();
        // Exactly what the store writes (#471): approval_id + reviewer,
        // plus bounded feedback on a rejection.
        let events = [
            event(
                1,
                task,
                RunEventKind::ApprovalRejected,
                start,
                serde_json::json!({
                    "approval_id": "00000000-0000-0000-0000-000000000001",
                    "reviewer": "bob",
                    "approval_feedback": "add a migration",
                }),
            ),
            event(
                2,
                task,
                RunEventKind::ApprovalGranted,
                start,
                serde_json::json!({
                    "approval_id": "00000000-0000-0000-0000-000000000002",
                    "reviewer": "carol",
                }),
            ),
        ];
        let rows = timeline(&TimelineSources {
            events: &events,
            tasks: &[],
            attempts: &[],
            artifacts: &[],
            run_started_at: start,
        });
        assert_eq!(rows[0].summary, "by bob · add a migration");
        assert_eq!(rows[1].summary, "by carol");
    }

    #[test]
    fn timeline_window_hides_earlier_events_and_counts_them() {
        let start = DateTime::from_timestamp(1_800_000_000, 0).unwrap();
        let task = TaskId::new();
        // One event past the window: the first event is hidden, the
        // rows start at seq 2, and the page can count the hidden one.
        let events: Vec<_> = (1..=101)
            .map(|seq| {
                event(
                    seq,
                    task,
                    RunEventKind::TaskClaimed,
                    start,
                    serde_json::json!({ "worker_id": "w1" }),
                )
            })
            .collect();
        let rows = timeline(&TimelineSources {
            events: &events,
            tasks: &[],
            attempts: &[],
            artifacts: &[],
            run_started_at: start,
        });
        assert_eq!(rows.len(), 100);
        assert_eq!(rows[0].seq, 2);
        assert_eq!(hidden_events(events.len()), 1);
        assert_eq!(hidden_events(0), 0);
    }

    #[test]
    fn long_multiline_failures_collapse_to_one_bounded_line() {
        let summary = one_line(format!("boom\n{}", "é".repeat(500)));
        assert!(summary.starts_with("boom é"));
        assert!(summary.ends_with('…'));
        assert_eq!(summary.chars().count(), MAX_SUMMARY_CHARS + 1);
    }
}
