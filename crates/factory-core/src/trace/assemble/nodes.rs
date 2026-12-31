//! Structural span construction and status-to-outcome mapping for run traces.

use super::{MAX_TRACE_NODES, NodeKind, SpanTone, TraceNode, TraceSource, span_id};
use crate::model::{ApprovalStatus, AttemptStatus, RunStatus, TaskStatus};

type SpanOutcome = (SpanTone, Option<String>);

pub(super) fn run_outcome(status: &RunStatus) -> SpanOutcome {
    match status {
        RunStatus::Succeeded => (SpanTone::Ok, None),
        RunStatus::Failed { .. } | RunStatus::TimedOut => {
            (SpanTone::Bad, Some(status.as_db_str().to_owned()))
        }
        RunStatus::Cancelled => (SpanTone::Warn, Some(status.as_db_str().to_owned())),
        RunStatus::Pending | RunStatus::Running | RunStatus::WaitingApproval { .. } => {
            (SpanTone::Warn, None)
        }
    }
}

pub(super) fn task_outcome(status: TaskStatus) -> SpanOutcome {
    match status {
        TaskStatus::Succeeded => (SpanTone::Ok, None),
        TaskStatus::Failed | TaskStatus::OutcomeUnknown => {
            (SpanTone::Bad, Some(status.as_db_str().to_owned()))
        }
        TaskStatus::Cancelled => (SpanTone::Warn, Some(status.as_db_str().to_owned())),
        TaskStatus::Blocked
        | TaskStatus::Ready
        | TaskStatus::Running
        | TaskStatus::WaitingApproval
        | TaskStatus::RetryScheduled => (SpanTone::Warn, None),
    }
}

pub(super) fn attempt_outcome(status: AttemptStatus, exit_code: Option<i32>) -> SpanOutcome {
    match status {
        AttemptStatus::Completed => match exit_code {
            Some(code) if code != 0 => (SpanTone::Bad, Some(format!("exit_{code}"))),
            Some(_) | None => (SpanTone::Ok, None),
        },
        AttemptStatus::Failed | AttemptStatus::LeaseExpired => {
            (SpanTone::Bad, Some(status.as_db_str().to_owned()))
        }
        AttemptStatus::Cancelled => (SpanTone::Warn, Some(status.as_db_str().to_owned())),
        AttemptStatus::Running => (SpanTone::Warn, None),
    }
}

pub(super) fn approval_outcome(status: ApprovalStatus) -> SpanOutcome {
    match status {
        ApprovalStatus::Approved => (SpanTone::Ok, None),
        ApprovalStatus::Rejected | ApprovalStatus::TimedOut => {
            (SpanTone::Bad, Some(status.as_db_str().to_owned()))
        }
        ApprovalStatus::Cancelled => (SpanTone::Warn, Some(status.as_db_str().to_owned())),
        ApprovalStatus::Pending => (SpanTone::Warn, None),
    }
}

pub(super) fn nodes(source: &TraceSource) -> (Vec<TraceNode>, bool) {
    let mut nodes = all_nodes(source);
    let truncated = nodes.len() > MAX_TRACE_NODES;
    nodes.truncate(MAX_TRACE_NODES);
    (nodes, truncated)
}

/// Every structural span: the run first, then states, attempts, approvals.
pub(in crate::trace) fn all_nodes(source: &TraceSource) -> Vec<TraceNode> {
    let run = &source.run;
    let root = span_id(run.id.as_uuid());
    let (tone, error_type) = run_outcome(&run.status);
    let mut nodes = vec![TraceNode {
        span_id: root.clone(),
        parent_span_id: None,
        kind: NodeKind::Run,
        name: run.workflow_name.clone(),
        status: run.status.as_db_str(),
        tone,
        error_type,
        exit_code: None,
        started_at: run.created_at,
        ended_at: run.status.is_terminal().then_some(run.updated_at),
        task_id: None,
        attempt_id: None,
        cost: Some(run.cost),
    }];
    for task in &source.tasks {
        let open = TaskStatus::OPEN.contains(&task.status);
        let (tone, error_type) = task_outcome(task.status);
        nodes.push(TraceNode {
            span_id: span_id(task.id.as_uuid()),
            parent_span_id: Some(root.clone()),
            kind: NodeKind::State,
            name: format!("{} #{}", task.state_name, task.visit_index),
            status: task.status.as_db_str(),
            tone,
            error_type,
            exit_code: None,
            started_at: task.created_at,
            ended_at: (!open).then_some(task.updated_at),
            task_id: Some(task.id),
            attempt_id: None,
            cost: None,
        });
    }
    for attempt in &source.attempts {
        let (tone, error_type) = attempt_outcome(attempt.status, attempt.exit_code);
        nodes.push(TraceNode {
            span_id: span_id(attempt.id.as_uuid()),
            parent_span_id: Some(span_id(attempt.task_id.as_uuid())),
            kind: NodeKind::Attempt,
            name: format!("attempt {}", attempt.number),
            status: attempt.status.as_db_str(),
            tone,
            error_type,
            exit_code: attempt.exit_code,
            started_at: attempt.started_at,
            ended_at: attempt.finished_at,
            task_id: Some(attempt.task_id),
            attempt_id: Some(attempt.id),
            cost: attempt.cost,
        });
    }
    for approval in &source.approvals {
        let (tone, error_type) = approval_outcome(approval.status);
        nodes.push(TraceNode {
            span_id: span_id(approval.id.as_uuid()),
            parent_span_id: Some(span_id(approval.task_id.as_uuid())),
            kind: NodeKind::Approval,
            name: "approval".to_owned(),
            status: approval.status.as_db_str(),
            tone,
            error_type,
            exit_code: None,
            started_at: approval.created_at,
            ended_at: approval.resolved_at,
            task_id: Some(approval.task_id),
            attempt_id: None,
            cost: None,
        });
    }
    nodes
}
