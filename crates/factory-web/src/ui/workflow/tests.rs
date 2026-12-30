use super::layout::{RenderMode, build_graph};
use super::{MAX_STAGE_EVENTS, Stage, StageEvent, attach_events};
use chrono::{TimeZone, Utc};
use factory_core::ids::{RunId, TaskId};
use factory_core::model::{RunEvent, RunEventKind, TaskStatus};
use std::collections::HashMap;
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
        event_type: RunEventKind::parse(event_type).unwrap(),
        payload_json: payload,
        created_at: Utc.timestamp_opt(0, 0).unwrap(),
    }
}

fn assert_no_overlapping_nodes(stages: &[Stage]) {
    for (i, a) in stages.iter().enumerate() {
        for b in stages.iter().skip(i + 1) {
            let overlap_x = a.x < b.x + b.width && b.x < a.x + a.width;
            let overlap_y = a.y < b.y + b.height && b.y < a.y + a.height;
            assert!(
                !(overlap_x && overlap_y),
                "nodes {} ({},{},{}x{}) and {} ({},{},{}x{}) overlap",
                a.name,
                a.x,
                a.y,
                a.width,
                a.height,
                b.name,
                b.x,
                b.y,
                b.width,
                b.height
            );
        }
    }
}

#[test]
fn branching_creates_distinct_edges_without_connecting_alternatives() {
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
    let graph = build_graph(&def, &[], RenderMode::Live);
    assert_no_overlapping_nodes(&graph.stages);
    assert_eq!(graph.edges.len(), 2);
    assert!(
        graph
            .edges
            .iter()
            .any(|e| e.from == "Check" && e.to == "Ship" && e.label == "ok")
    );
    assert!(
        graph
            .edges
            .iter()
            .any(|e| e.from == "Check" && e.to == "Hold" && e.label == "default")
    );
    assert!(
        !graph
            .edges
            .iter()
            .any(|e| e.from == "Ship" && e.to == "Hold")
    );
}

#[test]
fn plan_review_loop_ranks_recovery_under_earliest_parent_and_tracks_traversals() {
    let def = factory_dsl::parse_and_validate(include_str!(
        "../../../../../examples/plan-review-loop.yaml"
    ))
    .unwrap();
    let history = [
        ("Plan", TaskStatus::Succeeded),
        ("Review", TaskStatus::Succeeded),
        ("Decide", TaskStatus::Succeeded),
        ("PlanRevise", TaskStatus::Succeeded),
        ("Review", TaskStatus::Succeeded),
        ("Decide", TaskStatus::Succeeded),
        ("ApprovePlan", TaskStatus::Succeeded),
        ("Implement", TaskStatus::Succeeded),
        ("Verify", TaskStatus::Failed),
        ("VerifyDecide", TaskStatus::Succeeded),
        ("ImplementFix", TaskStatus::Succeeded),
        ("Verify", TaskStatus::Running),
    ];
    let graph = build_graph(&def, &history, RenderMode::Live);
    assert_no_overlapping_nodes(&graph.stages);

    let stage = |name: &str| graph.stages.iter().find(|s| s.name == name).unwrap();
    assert!(
        stage("PlanRevise").x < stage("ApprovePlan").x,
        "PlanRevise (x={}) should sit under Decide, left of ApprovePlan (x={})",
        stage("PlanRevise").x,
        stage("ApprovePlan").x
    );
    assert!(stage("Verify").expanded);
    assert!(!stage("Plan").expanded);
    assert!(!stage("Decide").expanded);

    let review_loop = graph
        .edges
        .iter()
        .find(|e| e.from == "PlanRevise" && e.to == "Review")
        .unwrap();
    assert!(review_loop.is_back);
    assert_eq!(review_loop.traversals, 1);
    assert_eq!(review_loop.state_class, "is-traversed");

    let fix_loop = graph
        .edges
        .iter()
        .find(|e| e.from == "ImplementFix" && e.to == "Verify")
        .unwrap();
    assert!(fix_loop.is_back);
    assert_eq!(fix_loop.traversals, 1);
    assert_eq!(fix_loop.state_class, "is-active-running");
    assert_ne!(fix_loop.active_glow_class, "");

    let to_escalate: Vec<_> = graph
        .edges
        .iter()
        .filter(|e| e.from == "Decide" && e.to == "Escalate")
        .collect();
    assert_eq!(to_escalate.len(), 1);
    assert_eq!(to_escalate[0].state_class, "is-untaken");
}

#[test]
fn events_map_to_stages_by_task_payload_and_run_fallbacks() {
    let def = factory_dsl::parse_and_validate(include_str!(
        "../../../../../examples/walking-skeleton.yaml"
    ))
    .unwrap();
    let mut graph = build_graph(
        &def,
        &[
            ("DraftPlan", TaskStatus::Running),
            ("WaitForApproval", TaskStatus::WaitingApproval),
        ],
        RenderMode::Live,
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
    attach_events(&mut graph.stages, &task_stage, &events);

    let by_name = |name: &str| graph.stages.iter().find(|s| s.name == name).unwrap();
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
    assert_eq!(gate.events.last().unwrap().tone, "bad");
    assert_eq!(
        graph.stages.iter().map(|s| s.events_total).sum::<usize>(),
        events.len() - 1
    );

    let failed = StageEvent::new(&events[4]);
    assert_eq!(failed.label, "Failed");
    assert_eq!(failed.detail, "boom");
    assert_eq!(failed.tone, "bad");
}

#[test]
fn timed_out_event_attaches_to_last_visited_stage_not_last_in_layout() {
    // The workflow loops Review → Implement; the run times out in Implement,
    // so the timeout must land on Implement even though Review comes later
    // in layout order.
    let def = factory_dsl::parse_and_validate(include_str!(
        "../../../../../examples/plan-review-loop.yaml"
    ))
    .unwrap();
    let mut graph = build_graph(
        &def,
        &[
            ("Review", TaskStatus::Succeeded),
            ("Implement", TaskStatus::Running),
        ],
        RenderMode::Live,
    );
    let task_stage: HashMap<TaskId, &str> = HashMap::new();
    let events = vec![
        event(
            1,
            None,
            "StepCompleted",
            serde_json::json!({ "state_name": "Review" }),
        ),
        event(
            2,
            None,
            "TaskClaimed",
            serde_json::json!({ "state_name": "Implement", "worker_id": "w1" }),
        ),
        event(3, None, "RunTimedOut", serde_json::json!({})),
    ];
    attach_events(&mut graph.stages, &task_stage, &events);

    let by_name = |name: &str| graph.stages.iter().find(|s| s.name == name).unwrap();
    assert!(
        by_name("Implement")
            .events
            .iter()
            .any(|e| e.label == "Run timed out"),
        "timeout must attach to Implement, the last visited stage"
    );
    assert!(
        !by_name("Review")
            .events
            .iter()
            .any(|e| e.label == "Run timed out"),
        "timeout must not attach to Review"
    );
}

#[test]
fn failed_run_completed_event_is_not_shown_as_success() {
    let failed = StageEvent::new(&event(
        1,
        None,
        "RunCompleted",
        serde_json::json!({ "status": "failed" }),
    ));
    assert_eq!(failed.label, "Run failed");
    assert_eq!(failed.tone, "bad");
    let succeeded = StageEvent::new(&event(
        2,
        None,
        "RunCompleted",
        serde_json::json!({ "status": "succeeded" }),
    ));
    assert_eq!(succeeded.label, "Run completed");
    assert_eq!(succeeded.tone, "ok");
}

#[test]
fn stage_event_strip_keeps_latest_and_counts_total() {
    let def = factory_dsl::parse_and_validate(include_str!(
        "../../../../../examples/walking-skeleton.yaml"
    ))
    .unwrap();
    let mut graph = build_graph(&def, &[], RenderMode::Live);
    let task = TaskId::from_uuid(Uuid::from_u128(9));
    let task_stage: HashMap<TaskId, &str> = HashMap::from([(task, "Implement")]);
    let events: Vec<RunEvent> = (1..=30)
        .map(|seq| event(seq, Some(task), "TaskClaimed", serde_json::json!({})))
        .collect();
    attach_events(&mut graph.stages, &task_stage, &events);
    let implement = graph.stages.iter().find(|s| s.name == "Implement").unwrap();
    assert_eq!(implement.events_total, 30);
    assert_eq!(implement.events.len(), MAX_STAGE_EVENTS);
    assert_eq!(implement.events.first().unwrap().seq, 7);
    assert_eq!(implement.events.last().unwrap().seq, 30);
}

#[test]
fn gate_loop_shows_latest_visit_and_back_edge() {
    let def = factory_dsl::parse_and_validate(include_str!(
        "../../../../../examples/walking-skeleton.yaml"
    ))
    .unwrap();
    let graph = build_graph(
        &def,
        &[
            ("DraftPlan", TaskStatus::Succeeded),
            ("WaitForApproval", TaskStatus::Succeeded),
            ("DraftPlan", TaskStatus::Succeeded),
            ("WaitForApproval", TaskStatus::WaitingApproval),
        ],
        RenderMode::Live,
    );
    assert_no_overlapping_nodes(&graph.stages);
    assert_eq!(
        graph
            .stages
            .iter()
            .map(|s| s.name.as_str())
            .collect::<Vec<_>>(),
        [
            "DraftPlan",
            "WaitForApproval",
            "Implement",
            "Verify",
            "Publish"
        ]
    );
    let reject = graph
        .edges
        .iter()
        .find(|e| e.from == "WaitForApproval" && e.to == "DraftPlan")
        .unwrap();
    assert!(reject.is_back);
    assert_eq!(reject.traversals, 1);
    assert_eq!(graph.stages[1].visits, 2);
    assert_eq!(graph.stages[1].status.label, "Waiting");
    assert!(graph.stages[1].expanded);
    assert_eq!(graph.stages[2].status.label, "Not run");
}
