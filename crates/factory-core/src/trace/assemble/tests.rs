use super::*;

fn usd(micros: i64) -> CostUsd {
    CostUsd::try_from_micros(micros).expect("cost")
}

fn attempt(task: TaskId, cost: Option<i64>) -> TraceAttempt {
    TraceAttempt {
        id: AttemptId::from_uuid(Uuid::new_v4()),
        task_id: task,
        number: 1,
        status: AttemptStatus::Completed,
        exit_code: Some(0),
        started_at: Utc::now(),
        finished_at: Some(Utc::now()),
        cost: cost.map(usd),
        error_kind: None,
        skills: Vec::new(),
        mcp_servers: Vec::new(),
    }
}

fn usage(attempt: &TraceAttempt, cost: i64) -> UsageTotal {
    UsageTotal {
        attempt_id: attempt.id,
        provider: "anthropic".to_owned(),
        model: "claude".to_owned(),
        calls: 1,
        tokens: TokenCounts {
            input: 10,
            output: 2,
            ..TokenCounts::default()
        },
        cost: usd(cost),
    }
}

fn source(cost: i64, attempts: Vec<TraceAttempt>, usage: Vec<UsageTotal>) -> TraceSource {
    TraceSource {
        run: TraceRun {
            id: RunId::from_uuid(Uuid::new_v4()),
            status: RunStatus::Succeeded,
            workflow_id: None,
            workflow_revision: None,
            workflow_name: "wf".to_owned(),
            workflow_sha256: "0".repeat(64),
            workflow_yaml: "not: [valid".to_owned(),
            base_commit_sha: "a".repeat(40),
            prompt: "p".to_owned(),
            cost: usd(cost),
            created_at: Utc::now(),
            updated_at: Utc::now(),
        },
        tasks: Vec::new(),
        attempts,
        approvals: Vec::new(),
        usage,
        pruned_at: None,
    }
}

fn reconciles(totals: TraceTotals) {
    assert_eq!(add(totals.attributed, totals.unattributed), totals.cost);
}

#[test]
fn token_totals_are_normalized_across_providers() {
    // #510: Anthropic input excludes cache tokens, OpenAI input includes
    // them, so the same 110 input tokens must total the same either way.
    let task = TaskId::from_uuid(Uuid::new_v4());
    let att = attempt(task, Some(200));
    let anthropic = UsageTotal {
        attempt_id: att.id,
        provider: "anthropic".to_owned(),
        model: "claude".to_owned(),
        calls: 1,
        tokens: TokenCounts {
            input: 10,
            output: 2,
            cache_read: 100,
            cache_write: 0,
            reasoning: 0,
        },
        cost: usd(100),
    };
    let openai = UsageTotal {
        attempt_id: att.id,
        provider: "openai".to_owned(),
        model: "gpt".to_owned(),
        calls: 1,
        tokens: TokenCounts {
            input: 110,
            output: 2,
            cache_read: 100,
            cache_write: 0,
            reasoning: 0,
        },
        cost: usd(100),
    };
    let trace = assemble_trace(source(200, vec![att], vec![anthropic, openai]));
    assert_eq!(trace.models.len(), 2);
    for model in &trace.models {
        assert_eq!(model.tokens.input, 110, "{}", model.provider);
    }
    assert_eq!(trace.totals.tokens.input, 220);
    assert_eq!(trace.totals.tokens.cache_read, 200);
}

#[test]
fn cost_reconciles_exactly_over_and_under_the_recorded_calls() {
    let task = TaskId::from_uuid(Uuid::new_v4());
    // Exact, the agent reported more (or a record was dropped), and a
    // crashed attempt whose spend was never recorded.
    let exact = attempt(task, Some(100));
    let under = attempt(task, Some(300));
    let unrecorded = attempt(task, None);
    let calls = vec![
        usage(&exact, 100),
        usage(&under, 120),
        usage(&unrecorded, 50),
    ];
    let trace = assemble_trace(source(400, vec![exact, under, unrecorded], calls));
    reconciles(trace.totals);
    assert_eq!(trace.totals.cost, usd(400));
    assert_eq!(trace.totals.attributed, usd(220));
    assert_eq!(trace.totals.unattributed, usd(180));
    assert_eq!(trace.totals.unrecorded, usd(50));
    assert_eq!(trace.totals.llm_calls, 3);
    assert_eq!(trace.models.len(), 1);
    assert_eq!(
        trace
            .attempts
            .iter()
            .map(|a| a.unattributed)
            .collect::<Vec<_>>(),
        vec![CostUsd::ZERO, usd(180), CostUsd::ZERO]
    );
}

#[test]
fn lease_expired_and_non_zero_exit_attempts_are_failures() {
    // #503/#504: lost and non-zero-exit attempts must not look successful.
    assert_eq!(
        attempt_outcome(AttemptStatus::LeaseExpired, None),
        (SpanTone::Bad, Some("lease_expired".to_owned()))
    );
    assert_eq!(
        attempt_outcome(AttemptStatus::Completed, Some(1)),
        (SpanTone::Bad, Some("exit_1".to_owned()))
    );
    assert_eq!(
        attempt_outcome(AttemptStatus::Completed, Some(0)),
        (SpanTone::Ok, None)
    );
    assert_eq!(
        attempt_outcome(AttemptStatus::Completed, None),
        (SpanTone::Ok, None)
    );
    for status in [
        AttemptStatus::Running,
        AttemptStatus::Completed,
        AttemptStatus::Failed,
        AttemptStatus::LeaseExpired,
        AttemptStatus::Cancelled,
    ] {
        let (tone, error) = attempt_outcome(status, Some(0));
        assert_eq!(tone == SpanTone::Ok, status == AttemptStatus::Completed);
        assert_eq!(
            error.is_some(),
            matches!(
                status,
                AttemptStatus::Failed | AttemptStatus::LeaseExpired | AttemptStatus::Cancelled
            )
        );
    }
}

#[test]
fn outcome_unknown_and_timed_out_spans_are_failures() {
    // #505: these must not render with the successful colour.
    assert_eq!(
        task_outcome(TaskStatus::OutcomeUnknown),
        (SpanTone::Bad, Some("outcome_unknown".to_owned()))
    );
    assert_eq!(
        run_outcome(&RunStatus::TimedOut),
        (SpanTone::Bad, Some("timed_out".to_owned()))
    );
    assert_eq!(
        approval_outcome(ApprovalStatus::TimedOut),
        (SpanTone::Bad, Some("timed_out".to_owned()))
    );
    for status in [
        TaskStatus::Blocked,
        TaskStatus::Ready,
        TaskStatus::Running,
        TaskStatus::WaitingApproval,
        TaskStatus::Succeeded,
        TaskStatus::Failed,
        TaskStatus::RetryScheduled,
        TaskStatus::OutcomeUnknown,
        TaskStatus::Cancelled,
    ] {
        let (tone, error) = task_outcome(status);
        assert_eq!(tone == SpanTone::Ok, status == TaskStatus::Succeeded);
        assert_eq!(
            error.is_some(),
            matches!(
                status,
                TaskStatus::Failed | TaskStatus::OutcomeUnknown | TaskStatus::Cancelled
            )
        );
    }
    for status in [
        ApprovalStatus::Pending,
        ApprovalStatus::Approved,
        ApprovalStatus::Rejected,
        ApprovalStatus::TimedOut,
        ApprovalStatus::Cancelled,
    ] {
        let (tone, error) = approval_outcome(status);
        assert_eq!(tone == SpanTone::Ok, status == ApprovalStatus::Approved);
        assert_eq!(
            error.is_some(),
            matches!(
                status,
                ApprovalStatus::Rejected | ApprovalStatus::TimedOut | ApprovalStatus::Cancelled
            )
        );
    }
}

#[test]
fn run_statuses_map_to_a_tone() {
    for status in [
        RunStatus::Pending,
        RunStatus::Running,
        RunStatus::WaitingApproval {
            approval_id: ApprovalId::from_uuid(Uuid::new_v4()),
        },
        RunStatus::Succeeded,
        RunStatus::Failed {
            error_code: "x".to_owned(),
            message: "y".to_owned(),
        },
        RunStatus::Cancelled,
        RunStatus::TimedOut,
    ] {
        let (tone, error) = run_outcome(&status);
        assert_eq!(tone == SpanTone::Ok, status == RunStatus::Succeeded);
        assert_eq!(
            error.is_some(),
            matches!(
                status,
                RunStatus::Failed { .. } | RunStatus::Cancelled | RunStatus::TimedOut
            )
        );
    }
}

#[test]
fn ids_are_deterministic_and_attempts_nest_under_their_state() {
    let task = TraceTask {
        id: TaskId::from_uuid(Uuid::new_v4()),
        state_name: "Plan".to_owned(),
        visit_index: 2,
        status: TaskStatus::Running,
        created_at: Utc::now(),
        updated_at: Utc::now(),
    };
    let mut src = source(0, vec![attempt(task.id, None)], Vec::new());
    src.tasks.push(task);
    let run_id = src.run.id;
    let trace = assemble_trace(src);
    assert_eq!(trace.trace_id, run_id.as_uuid().simple().to_string());
    assert!(trace.nodes.iter().all(|n| n.span_id.len() == 16));
    let [run, state, attempt] = trace.nodes.as_slice() else {
        panic!("expected three spans, got {:?}", trace.nodes);
    };
    assert_eq!(state.name, "Plan #2");
    assert_eq!(state.ended_at, None);
    assert_eq!(state.parent_span_id.as_ref(), Some(&run.span_id));
    assert_eq!(attempt.parent_span_id.as_ref(), Some(&state.span_id));
}
