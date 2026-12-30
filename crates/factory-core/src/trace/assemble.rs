//! Builds a run's trace from stored rows. Pure, so the API, the UI and a
//! later exporter cannot disagree.

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use factory_dsl::{StateDef, TaskAction};
use sha2::{Digest as _, Sha256};
use uuid::Uuid;

use super::model::{TokenCounts, UsageTotal};
use crate::ids::{ApprovalId, AttemptId, RunId, TaskId, WorkflowId};
use crate::mcp::ResolvedMcpServerRef;
use crate::model::{ApprovalStatus, AttemptStatus, CostUsd, RunStatus, TaskStatus};
use crate::skill::ResolvedSkillRef;

/// Most structural spans one trace carries.
pub const MAX_TRACE_NODES: usize = 2_000;

/// The run row a trace is rooted at.
#[derive(Debug, Clone)]
pub struct TraceRun {
    pub id: RunId,
    pub status: RunStatus,
    pub workflow_id: Option<WorkflowId>,
    pub workflow_revision: Option<u32>,
    pub workflow_name: String,
    pub workflow_sha256: String,
    pub workflow_yaml: String,
    pub base_commit_sha: String,
    pub prompt: String,
    pub cost: CostUsd,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// One state visit.
#[derive(Debug, Clone)]
pub struct TraceTask {
    pub id: TaskId,
    pub state_name: String,
    pub visit_index: u32,
    pub status: TaskStatus,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct TraceAttempt {
    pub id: AttemptId,
    pub task_id: TaskId,
    pub number: u32,
    pub status: AttemptStatus,
    /// The harness exit code; `None` until it ran. A `Completed` attempt
    /// with a non-zero code failed (verification/agent exited 1).
    pub exit_code: Option<i32>,
    pub started_at: DateTime<Utc>,
    pub finished_at: Option<DateTime<Utc>>,
    /// The recorded spend; `None` until the worker debits it.
    pub cost: Option<CostUsd>,
    pub error_kind: Option<String>,
    pub skills: Vec<ResolvedSkillRef>,
    pub mcp_servers: Vec<ResolvedMcpServerRef>,
}

#[derive(Debug, Clone)]
pub struct TraceApproval {
    pub id: ApprovalId,
    pub task_id: TaskId,
    pub status: ApprovalStatus,
    pub created_at: DateTime<Utc>,
    pub resolved_at: Option<DateTime<Utc>>,
}

/// Rows of one run, tasks and attempts in start order.
#[derive(Debug, Clone)]
pub struct TraceSource {
    pub run: TraceRun,
    pub tasks: Vec<TraceTask>,
    pub attempts: Vec<TraceAttempt>,
    pub approvals: Vec<TraceApproval>,
    pub usage: Vec<UsageTotal>,
    pub pruned_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeKind {
    Run,
    State,
    Attempt,
    Approval,
}

impl NodeKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Run => "run",
            Self::State => "state",
            Self::Attempt => "attempt",
            Self::Approval => "approval",
        }
    }
}

/// How a structural span ended, for presentation and export: success,
/// not-yet/uncertain, or failure. Computed once, exhaustively, from the
/// typed statuses (and an attempt's exit code), so the exporter and the
/// UI cannot disagree — and a renamed DB string cannot silently turn a
/// failure green.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpanTone {
    Ok,
    Warn,
    Bad,
}

impl SpanTone {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Warn => "warn",
            Self::Bad => "bad",
        }
    }
}

type SpanOutcome = (SpanTone, Option<String>);

fn run_outcome(status: &RunStatus) -> SpanOutcome {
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

fn task_outcome(status: TaskStatus) -> SpanOutcome {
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

fn attempt_outcome(status: AttemptStatus, exit_code: Option<i32>) -> SpanOutcome {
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

fn approval_outcome(status: ApprovalStatus) -> SpanOutcome {
    match status {
        ApprovalStatus::Approved => (SpanTone::Ok, None),
        ApprovalStatus::Rejected | ApprovalStatus::TimedOut => {
            (SpanTone::Bad, Some(status.as_db_str().to_owned()))
        }
        ApprovalStatus::Cancelled => (SpanTone::Warn, Some(status.as_db_str().to_owned())),
        ApprovalStatus::Pending => (SpanTone::Warn, None),
    }
}

/// A structural span, derived from a row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceNode {
    pub span_id: String,
    pub parent_span_id: Option<String>,
    pub kind: NodeKind,
    pub name: String,
    pub status: &'static str,
    /// Presentation tone, computed from the typed status (see [`SpanTone`]).
    pub tone: SpanTone,
    /// Export `error.type`, if the span failed; `exit_{code}` for a
    /// `Completed` attempt whose harness exited non-zero.
    pub error_type: Option<String>,
    /// The harness exit code, on attempt spans.
    pub exit_code: Option<i32>,
    pub started_at: DateTime<Utc>,
    pub ended_at: Option<DateTime<Utc>>,
    pub task_id: Option<TaskId>,
    pub attempt_id: Option<AttemptId>,
    /// Set on run and attempt spans.
    pub cost: Option<CostUsd>,
}

/// `cost == attributed + unattributed`, always.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TraceTotals {
    /// The run's recorded cost.
    pub cost: CostUsd,
    /// Covered by recorded model calls.
    pub attributed: CostUsd,
    /// Recorded spend no stored call explains: dropped records, or an
    /// agent reporting more than the proxy saw.
    pub unattributed: CostUsd,
    /// Calls whose spend the run has not recorded (yet).
    pub unrecorded: CostUsd,
    pub llm_calls: u64,
    pub tokens: TokenCounts,
}

/// Totals of one provider and model across the run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelTotal {
    pub provider: String,
    pub model: String,
    pub calls: u64,
    pub tokens: TokenCounts,
    pub cost: CostUsd,
}

/// What an attempt ran with.
#[derive(Debug, Clone)]
pub struct AttemptTrace {
    pub attempt_id: AttemptId,
    pub unattributed: CostUsd,
    pub skills: Vec<ResolvedSkillRef>,
    pub mcp_servers: Vec<ResolvedMcpServerRef>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PromptRevision {
    pub state_name: String,
    /// SHA-256 of the state's prompt template.
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceRevisions {
    pub workflow_id: Option<WorkflowId>,
    pub workflow_revision: Option<u32>,
    pub workflow_sha256: String,
    pub base_commit_sha: String,
    pub run_prompt_sha256: String,
    pub prompts: Vec<PromptRevision>,
}

#[derive(Debug, Clone)]
pub struct Trace {
    pub trace_id: String,
    pub run_id: RunId,
    pub nodes: Vec<TraceNode>,
    pub totals: TraceTotals,
    pub models: Vec<ModelTotal>,
    pub attempts: Vec<AttemptTrace>,
    pub revisions: TraceRevisions,
    pub pruned_at: Option<DateTime<Utc>>,
    /// Some structural spans were left out by [`MAX_TRACE_NODES`].
    pub truncated: bool,
}

/// The run's UUID bytes, in hex.
#[must_use]
pub fn trace_id(run_id: RunId) -> String {
    hex::encode(run_id.as_uuid().as_bytes())
}

/// The first 8 bytes of SHA-256 of `bytes`.
pub(super) fn span_id_of(bytes: &[u8]) -> [u8; 8] {
    let digest = Sha256::digest(bytes);
    let mut id = [0; 8];
    for (to, from) in id.iter_mut().zip(digest) {
        *to = from;
    }
    id
}

/// The first 8 bytes of SHA-256 of a row's UUID, in hex.
#[must_use]
pub fn span_id(row: Uuid) -> String {
    hex::encode(span_id_of(row.as_bytes()))
}

pub(super) fn sha256_hex(text: &str) -> String {
    hex::encode(Sha256::digest(text.as_bytes()))
}

fn add(a: CostUsd, b: CostUsd) -> CostUsd {
    CostUsd::try_from_micros(a.as_micros().saturating_add(b.as_micros())).unwrap_or(CostUsd::ZERO)
}

/// `a - b`, or zero.
fn sub(a: CostUsd, b: CostUsd) -> CostUsd {
    CostUsd::try_from_micros(a.as_micros().saturating_sub(b.as_micros()).max(0))
        .unwrap_or(CostUsd::ZERO)
}

pub(super) fn prompt_revisions(yaml: &str) -> Vec<PromptRevision> {
    // A snapshot this build cannot parse still has a readable trace.
    let Ok(workflow) = factory_dsl::parse_str(yaml) else {
        return Vec::new();
    };
    workflow
        .states
        .iter()
        .filter_map(|(name, state)| match state {
            StateDef::Task(task) => match &task.action {
                TaskAction::OmpYolo(agent) => Some(PromptRevision {
                    state_name: name.clone(),
                    sha256: sha256_hex(&agent.prompt),
                }),
                TaskAction::Command(_) | TaskAction::GitPublish(_) => None,
            },
            StateDef::WaitForApproval(_)
            | StateDef::Choice(_)
            | StateDef::Pass(_)
            | StateDef::Succeed(_)
            | StateDef::Fail(_) => None,
        })
        .collect()
}

struct Costs {
    totals: TraceTotals,
    models: Vec<ModelTotal>,
    unattributed_by_attempt: BTreeMap<Uuid, CostUsd>,
}

fn costs(run_cost: CostUsd, attempts: &[TraceAttempt], usage: &[UsageTotal]) -> Costs {
    let mut totals = TraceTotals {
        cost: run_cost,
        ..TraceTotals::default()
    };
    let mut models: BTreeMap<(&str, &str), ModelTotal> = BTreeMap::new();
    let mut called: BTreeMap<Uuid, CostUsd> = BTreeMap::new();
    for row in usage {
        totals.llm_calls = totals.llm_calls.saturating_add(row.calls);
        // Totals are provider-normalized, so the API, the UI and the
        // exporter (which normalizes the same way) cannot disagree.
        let tokens = row.tokens.normalized_for_provider(&row.provider);
        totals.tokens = totals.tokens.saturating_add(tokens);
        let spent = called
            .entry(row.attempt_id.as_uuid())
            .or_insert(CostUsd::ZERO);
        *spent = add(*spent, row.cost);
        let model = models
            .entry((row.provider.as_str(), row.model.as_str()))
            .or_insert_with(|| ModelTotal {
                provider: row.provider.clone(),
                model: row.model.clone(),
                calls: 0,
                tokens: TokenCounts::default(),
                cost: CostUsd::ZERO,
            });
        model.calls = model.calls.saturating_add(row.calls);
        model.tokens = model.tokens.saturating_add(tokens);
        model.cost = add(model.cost, row.cost);
    }
    let mut unattributed_by_attempt = BTreeMap::new();
    for attempt in attempts {
        let id = attempt.id.as_uuid();
        let recorded = attempt.cost.unwrap_or(CostUsd::ZERO);
        let calls = called.get(&id).copied().unwrap_or(CostUsd::ZERO);
        totals.attributed = add(totals.attributed, calls.min(recorded));
        totals.unrecorded = add(totals.unrecorded, sub(calls, recorded));
        unattributed_by_attempt.insert(id, sub(recorded, calls));
    }
    totals.attributed = totals.attributed.min(run_cost);
    totals.unattributed = sub(run_cost, totals.attributed);
    Costs {
        totals,
        models: models.into_values().collect(),
        unattributed_by_attempt,
    }
}

fn nodes(source: &TraceSource) -> (Vec<TraceNode>, bool) {
    let mut nodes = all_nodes(source);
    let truncated = nodes.len() > MAX_TRACE_NODES;
    nodes.truncate(MAX_TRACE_NODES);
    (nodes, truncated)
}

/// Every structural span: the run first, then states, attempts, approvals.
pub(super) fn all_nodes(source: &TraceSource) -> Vec<TraceNode> {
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

#[must_use]
pub fn assemble_trace(source: TraceSource) -> Trace {
    let (nodes, truncated) = nodes(&source);
    let Costs {
        totals,
        models,
        mut unattributed_by_attempt,
    } = costs(source.run.cost, &source.attempts, &source.usage);
    let revisions = TraceRevisions {
        workflow_id: source.run.workflow_id,
        workflow_revision: source.run.workflow_revision,
        workflow_sha256: source.run.workflow_sha256,
        base_commit_sha: source.run.base_commit_sha,
        run_prompt_sha256: sha256_hex(&source.run.prompt),
        prompts: prompt_revisions(&source.run.workflow_yaml),
    };
    let attempts = source
        .attempts
        .into_iter()
        .take(MAX_TRACE_NODES)
        .map(|attempt| AttemptTrace {
            attempt_id: attempt.id,
            unattributed: unattributed_by_attempt
                .remove(&attempt.id.as_uuid())
                .unwrap_or(CostUsd::ZERO),
            skills: attempt.skills,
            mcp_servers: attempt.mcp_servers,
        })
        .collect();
    Trace {
        trace_id: trace_id(source.run.id),
        run_id: source.run.id,
        nodes,
        totals,
        models,
        attempts,
        revisions,
        pruned_at: source.pruned_at,
        truncated,
    }
}

#[cfg(test)]
mod tests;
