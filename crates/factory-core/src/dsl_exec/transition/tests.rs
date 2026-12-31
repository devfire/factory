use super::*;
use crate::test_support::{StubArtifactStore, test_claimed_task};
use chrono::Utc;

struct EmptyArtifacts;
impl StubArtifactStore for EmptyArtifacts {}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn implement_to_verify_drops_raw_stdout_and_envelopes_while_choice_keeps_verdict() {
    let yaml = include_str!("../../../../../examples/plan-review-loop.yaml");
    let (workflow, _) = crate::dsl_exec::parse_workflow(yaml).unwrap();
    let mut claimed = test_claimed_task(Utc::now());
    let artifacts = EmptyArtifacts;

    // 1. Implement -> Verify with multi-MB stdout and an agent_end envelope.
    let large_stdout = "x".repeat(2_400_000);
    let agent_envelope = serde_json::json!({
        "type": "agent_end",
        "messages": [{"role": "assistant", "content": "x".repeat(64_000)}],
    });
    let implement_output = serde_json::json!({
        "exit_code": 0,
        "cost_usd": "0.42",
        "structured_output": agent_envelope,
        "stdout": large_stdout,
        "output_revision_ref": "refs/factory/runs/run-1/task-1",
        "output_commit_sha": "e88ac8b179f40b7ab2a85849cbe690ce0dfdd259",
        "change_request_url": null,
    });
    let action = resolve_next_action(
        &workflow,
        &artifacts,
        &claimed,
        NextTransitionInput {
            now: Utc::now(),
            next_target: Some("Verify"),
            end: false,
            output_json: implement_output,
            use_output_revision: true,
            pending_artifacts: &[],
        },
    )
    .await
    .unwrap();

    let NextRunAction::ScheduleTask {
        state_name,
        input_json,
        use_output_revision,
        ..
    } = action
    else {
        panic!("expected ScheduleTask for Verify");
    };
    assert_eq!(state_name.as_str(), "Verify");
    assert!(use_output_revision);
    assert!(input_json.get("stdout").is_none());
    assert!(input_json.get("structured_output").is_none());
    assert_eq!(
        input_json["output_commit_sha"],
        "e88ac8b179f40b7ab2a85849cbe690ce0dfdd259"
    );
    assert_eq!(
        input_json["output_revision_ref"],
        "refs/factory/runs/run-1/task-1"
    );
    assert!(serde_json::to_vec(&input_json).unwrap().len() < 1024);

    // 2. Review -> Decide (Choice) keeps structured verdict + artifact ref, drops stdout.
    claimed.task.state_name = StateName::parse("Review").unwrap();
    let review_artifact = NewArtifact::new(
        RelativeArtifactPath::parse("review.md").unwrap(),
        "text/markdown",
        b"looks good".to_vec(),
    )
    .unwrap();
    let review_output = serde_json::json!({
        "exit_code": 0,
        "structured_output": { "verdict": "approved" },
        "stdout": "y".repeat(1_000_000),
    });
    let choice_action = resolve_next_action(
        &workflow,
        &artifacts,
        &claimed,
        NextTransitionInput {
            now: Utc::now(),
            next_target: Some("Decide"),
            end: false,
            output_json: review_output,
            use_output_revision: false,
            pending_artifacts: &[review_artifact],
        },
    )
    .await
    .unwrap();

    let NextRunAction::ScheduleTask {
        state_name: choice_state_name,
        input_json: choice_input,
        ..
    } = choice_action
    else {
        panic!("expected ScheduleTask for Decide");
    };
    assert_eq!(choice_state_name.as_str(), "Decide");
    assert!(choice_input.get("stdout").is_none());
    assert_eq!(
        choice_input
            .pointer("/structured_output/verdict")
            .and_then(serde_json::Value::as_str),
        Some("approved")
    );
    assert_eq!(
        choice_input
            .pointer("/artifacts/0/logical_path")
            .and_then(serde_json::Value::as_str),
        Some("review.md")
    );

    let StateDef::Choice(choice) = workflow.states.get("Decide").unwrap() else {
        panic!("Decide must be a Choice state");
    };
    let mut eval_ctx = choice_input;
    eval_ctx
        .as_object_mut()
        .unwrap()
        .insert("visit_index".to_owned(), serde_json::json!(1));
    assert_eq!(
        factory_dsl::eval_choice("Decide", choice, &eval_ctx).unwrap(),
        "ApprovePlan"
    );
}

#[tokio::test]
async fn approval_timeout_is_clamped_to_the_remaining_wall_clock() {
    let now = Utc::now();
    let mut claimed = test_claimed_task(now);
    claimed.run.wall_clock_deadline_at = now + chrono::Duration::seconds(3600);
    let plan = NewArtifact::new(
        RelativeArtifactPath::parse("plan.md").unwrap(),
        "text/markdown",
        b"plan".to_vec(),
    )
    .unwrap();
    let wait = WaitForApprovalState {
        prompt: "ok?".to_owned(),
        plan_artifact: "plan.md".to_owned(),
        timeout_secs: 86_400,
        on_approve: "Next".to_owned(),
        on_reject: "Next".to_owned(),
    };
    let action = build_wait_for_approval_action(
        &EmptyArtifacts,
        &claimed,
        now,
        StateName::parse("Gate").unwrap(),
        &wait,
        &[plan],
        false,
    )
    .await
    .unwrap();
    let NextRunAction::WaitForApproval { timeout, .. } = action else {
        panic!("expected WaitForApproval");
    };
    assert_eq!(timeout, Duration::from_secs(3600));
}

#[tokio::test]
async fn pass_choice_choice_forwards_fields_and_keeps_messages_answer() {
    let yaml = "version: \"1\"\nname: fwd\nstart_at: Seed\nstates:\n  Seed:\n    type: pass\n    result:\n      mode: a\n      target: b\n    next: ChooseMode\n  ChooseMode:\n    type: choice\n    choices:\n      - condition:\n          string_equals:\n            variable: $.mode\n            value: a\n        next: ChooseTarget\n    default: Done\n  ChooseTarget:\n    type: choice\n    choices:\n      - condition:\n          string_equals:\n            variable: $.target\n            value: b\n        next: Done\n    default: Failed\n  Done:\n    type: succeed\n  Failed:\n    type: fail\n    error_code: NoTarget\n    cause: target missing\n";
    let (workflow, _) = crate::dsl_exec::parse_workflow(yaml).unwrap();
    let claimed = test_claimed_task(Utc::now());
    let artifacts = EmptyArtifacts;

    // Pass result -> ChooseMode: `target` survives even though ChooseMode
    // only reads `mode`.
    let first = resolve_next_action(
        &workflow,
        &artifacts,
        &claimed,
        NextTransitionInput {
            now: Utc::now(),
            next_target: Some("ChooseMode"),
            end: false,
            output_json: serde_json::json!({"mode": "a", "target": "b"}),
            use_output_revision: false,
            pending_artifacts: &[],
        },
    )
    .await
    .unwrap();
    let NextRunAction::ScheduleTask {
        input_json: mode_input,
        ..
    } = first
    else {
        panic!("expected ScheduleTask for ChooseMode");
    };
    assert_eq!(mode_input["target"], "b");

    // ChooseMode -> ChooseTarget: the second Choice reaches its branch.
    let second = resolve_next_action(
        &workflow,
        &artifacts,
        &claimed,
        NextTransitionInput {
            now: Utc::now(),
            next_target: Some("ChooseTarget"),
            end: false,
            output_json: mode_input,
            use_output_revision: false,
            pending_artifacts: &[],
        },
    )
    .await
    .unwrap();
    let NextRunAction::ScheduleTask {
        input_json: target_input,
        ..
    } = second
    else {
        panic!("expected ScheduleTask for ChooseTarget");
    };
    let StateDef::Choice(choice) = workflow.states.get("ChooseTarget").unwrap() else {
        panic!("ChooseTarget must be a Choice state");
    };
    assert_eq!(
        factory_dsl::eval_choice("ChooseTarget", choice, &target_input).unwrap(),
        "Done"
    );

    // An answer containing `messages` is not discarded as an envelope.
    let with_messages = resolve_next_action(
        &workflow,
        &artifacts,
        &claimed,
        NextTransitionInput {
            now: Utc::now(),
            next_target: Some("ChooseMode"),
            end: false,
            output_json: serde_json::json!({
                "mode": "a",
                "target": "b",
                "structured_output": {
                    "messages": [{"role": "user", "content": "hi"}],
                    "verdict": "ok"
                }
            }),
            use_output_revision: false,
            pending_artifacts: &[],
        },
    )
    .await
    .unwrap();
    let NextRunAction::ScheduleTask {
        input_json: msg_input,
        ..
    } = with_messages
    else {
        panic!("expected ScheduleTask for ChooseMode");
    };
    assert_eq!(
        msg_input.pointer("/structured_output/messages/0/content"),
        Some(&serde_json::json!("hi"))
    );
    let StateDef::Choice(mode_choice) = workflow.states.get("ChooseMode").unwrap() else {
        panic!("ChooseMode must be a Choice state");
    };
    assert_eq!(
        factory_dsl::eval_choice("ChooseMode", mode_choice, &msg_input).unwrap(),
        "ChooseTarget"
    );
}

#[tokio::test]
async fn offloaded_structured_output_restores_choice_verdict() {
    let yaml = include_str!("../../../../../examples/plan-review-loop.yaml");
    let (workflow, _) = crate::dsl_exec::parse_workflow(yaml).unwrap();
    let claimed = test_claimed_task(Utc::now());
    let artifacts = EmptyArtifacts;

    // Review offloads a >16 KiB structured_output: output_json carries
    // null plus an artifact ref, the full JSON is the pending artifact.
    let full = serde_json::json!({
        "verdict": "approved",
        "summary": "x".repeat(17 * 1024),
    });
    let artifact = NewArtifact::new(
        RelativeArtifactPath::parse("logs/Review-task-structured-output.json").unwrap(),
        "application/json",
        serde_json::to_vec(&full).unwrap(),
    )
    .unwrap();
    let review_output = serde_json::json!({
        "exit_code": 0,
        "structured_output": null,
        "structured_output_artifact": {
            "id": artifact.id().to_string(),
            "logical_path": "logs/Review-task-structured-output.json",
        },
    });
    let action = resolve_next_action(
        &workflow,
        &artifacts,
        &claimed,
        NextTransitionInput {
            now: Utc::now(),
            next_target: Some("Decide"),
            end: false,
            output_json: review_output,
            use_output_revision: false,
            pending_artifacts: &[artifact],
        },
    )
    .await
    .unwrap();
    let NextRunAction::ScheduleTask { input_json, .. } = action else {
        panic!("expected ScheduleTask for Decide");
    };
    assert_eq!(
        input_json
            .pointer("/structured_output/verdict")
            .and_then(serde_json::Value::as_str),
        Some("approved")
    );
    assert!(input_json.pointer("/structured_output/summary").is_none());
    assert!(serde_json::to_vec(&input_json).unwrap().len() < 1024);
    let StateDef::Choice(choice) = workflow.states.get("Decide").unwrap() else {
        panic!("Decide must be a Choice state");
    };
    assert_eq!(
        factory_dsl::eval_choice("Decide", choice, &input_json).unwrap(),
        "ApprovePlan"
    );
}

#[tokio::test]
async fn offloaded_structured_output_survives_pass_before_choice() {
    let yaml = "version: \"1\"\nname: pass-before-choice\nstart_at: Forward\nstates:\n  Forward:\n    type: pass\n    next: Decide\n  Decide:\n    type: choice\n    choices:\n      - condition:\n          string_equals:\n            variable: $.structured_output.verdict\n            value: approved\n        next: Done\n    default: Failed\n  Done:\n    type: succeed\n  Failed:\n    type: fail\n    error_code: Unexpected\n    cause: verdict missing\n";
    let (workflow, _) = crate::dsl_exec::parse_workflow(yaml).unwrap();
    let claimed = test_claimed_task(Utc::now());
    let artifacts = EmptyArtifacts;

    let full = serde_json::json!({
        "verdict": "approved",
        "findings": "x".repeat(17 * 1024),
    });
    let artifact = NewArtifact::new(
        RelativeArtifactPath::parse("logs/Review-task-structured-output.json").unwrap(),
        "application/json",
        serde_json::to_vec(&full).unwrap(),
    )
    .unwrap();
    let review_output = serde_json::json!({
        "exit_code": 0,
        "structured_output": null,
        "structured_output_artifact": {
            "id": artifact.id().to_string(),
            "logical_path": "logs/Review-task-structured-output.json",
        },
    });

    // First hop: Review -> Pass (with pending artifact).
    let pass_action = resolve_next_action(
        &workflow,
        &artifacts,
        &claimed,
        NextTransitionInput {
            now: Utc::now(),
            next_target: Some("Forward"),
            end: false,
            output_json: review_output,
            use_output_revision: false,
            pending_artifacts: &[artifact],
        },
    )
    .await
    .unwrap();
    let NextRunAction::ScheduleTask {
        input_json: pass_input,
        ..
    } = pass_action
    else {
        panic!("expected ScheduleTask for Forward");
    };

    // Second hop: Pass -> Decide (no pending artifacts).
    let choice_action = resolve_next_action(
        &workflow,
        &artifacts,
        &claimed,
        NextTransitionInput {
            now: Utc::now(),
            next_target: Some("Decide"),
            end: false,
            output_json: pass_input,
            use_output_revision: false,
            pending_artifacts: &[],
        },
    )
    .await
    .unwrap();
    let NextRunAction::ScheduleTask {
        input_json: choice_input,
        ..
    } = choice_action
    else {
        panic!("expected ScheduleTask for Decide");
    };
    assert_eq!(
        choice_input
            .pointer("/structured_output/verdict")
            .and_then(serde_json::Value::as_str),
        Some("approved")
    );
    assert!(
        choice_input
            .pointer("/structured_output/findings")
            .is_none()
    );
    let StateDef::Choice(choice) = workflow.states.get("Decide").unwrap() else {
        panic!("Decide must be a Choice state");
    };
    assert_eq!(
        factory_dsl::eval_choice("Decide", choice, &choice_input).unwrap(),
        "Done"
    );
}

#[tokio::test]
async fn null_structured_output_takes_choice_default() {
    let yaml = "version: \"1\"\nname: null-choice\nstart_at: Decide\nstates:\n  Decide:\n    type: choice\n    choices:\n      - condition:\n          string_equals:\n            variable: $.structured_output.verdict\n            value: approved\n        next: Approved\n    default: Escalate\n  Approved:\n    type: succeed\n  Escalate:\n    type: succeed\n";
    let (workflow, _) = crate::dsl_exec::parse_workflow(yaml).unwrap();
    let claimed = test_claimed_task(Utc::now());
    let artifacts = EmptyArtifacts;

    let action = resolve_next_action(
        &workflow,
        &artifacts,
        &claimed,
        NextTransitionInput {
            now: Utc::now(),
            next_target: Some("Decide"),
            end: false,
            output_json: serde_json::json!({
                "exit_code": 0,
                "structured_output": null,
            }),
            use_output_revision: false,
            pending_artifacts: &[],
        },
    )
    .await
    .unwrap();

    let NextRunAction::ScheduleTask { input_json, .. } = action else {
        panic!("expected ScheduleTask for Decide");
    };
    assert!(input_json.get("structured_output").is_none());
    let StateDef::Choice(choice) = workflow.states.get("Decide").unwrap() else {
        panic!("Decide must be a Choice state");
    };
    assert_eq!(
        factory_dsl::eval_choice("Decide", choice, &input_json).unwrap(),
        "Escalate"
    );
}

#[tokio::test]
async fn null_task_fields_match_is_present_false() {
    let yaml = "version: \"1\"\nname: null-is-present\nstart_at: Decide\nstates:\n  Decide:\n    type: choice\n    choices:\n      - condition:\n          and:\n            - is_present:\n                variable: $.change_request_url\n                value: false\n            - is_present:\n                variable: $.structured_output\n                value: false\n        next: Absent\n    default: Present\n  Absent:\n    type: succeed\n  Present:\n    type: succeed\n";
    let (workflow, _) = crate::dsl_exec::parse_workflow(yaml).unwrap();
    let claimed = test_claimed_task(Utc::now());
    let artifacts = EmptyArtifacts;

    let action = resolve_next_action(
        &workflow,
        &artifacts,
        &claimed,
        NextTransitionInput {
            now: Utc::now(),
            next_target: Some("Decide"),
            end: false,
            output_json: serde_json::json!({
                "exit_code": 0,
                "cost_usd": null,
                "structured_output": null,
                "output_revision_ref": null,
                "output_commit_sha": null,
                "change_request_url": null,
            }),
            use_output_revision: false,
            pending_artifacts: &[],
        },
    )
    .await
    .unwrap();

    let NextRunAction::ScheduleTask { input_json, .. } = action else {
        panic!("expected ScheduleTask for Decide");
    };
    let StateDef::Choice(choice) = workflow.states.get("Decide").unwrap() else {
        panic!("Decide must be a Choice state");
    };
    assert_eq!(
        factory_dsl::eval_choice("Decide", choice, &input_json).unwrap(),
        "Absent"
    );
}

#[tokio::test]
async fn unreadable_offloaded_structured_output_returns_invalid_transition() {
    let yaml = "version: \"1\"\nname: missing-offload\nstart_at: Decide\nstates:\n  Decide:\n    type: choice\n    choices:\n      - condition:\n          string_equals:\n            variable: $.structured_output.verdict\n            value: approved\n        next: Approved\n    default: Escalate\n  Approved:\n    type: succeed\n  Escalate:\n    type: succeed\n";
    let (workflow, _) = crate::dsl_exec::parse_workflow(yaml).unwrap();
    let claimed = test_claimed_task(Utc::now());
    let artifacts = EmptyArtifacts;

    let err = resolve_next_action(
        &workflow,
        &artifacts,
        &claimed,
        NextTransitionInput {
            now: Utc::now(),
            next_target: Some("Decide"),
            end: false,
            output_json: serde_json::json!({
                "exit_code": 0,
                "structured_output": null,
                "structured_output_artifact": {
                    "id": ArtifactId::new().to_string(),
                    "logical_path": "logs/Review-task-structured-output.json",
                },
            }),
            use_output_revision: false,
            pending_artifacts: &[],
        },
    )
    .await
    .unwrap_err();

    assert!(
        matches!(
            err,
            RunStoreError::InvalidTransition { ref reason }
                if reason.contains("field `structured_output` exceeds the 16384 byte transition limit")
        ),
        "unexpected error: {err:?}"
    );
}

#[tokio::test]
async fn oversized_non_null_choice_field_returns_invalid_transition() {
    let yaml = "version: \"1\"\nname: oversized-leaf\nstart_at: Decide\nstates:\n  Decide:\n    type: choice\n    choices:\n      - condition:\n          string_equals:\n            variable: $.structured_output.verdict\n            value: approved\n        next: Approved\n    default: Escalate\n  Approved:\n    type: succeed\n  Escalate:\n    type: succeed\n";
    let (workflow, _) = crate::dsl_exec::parse_workflow(yaml).unwrap();
    let claimed = test_claimed_task(Utc::now());
    let artifacts = EmptyArtifacts;

    let err = resolve_next_action(
        &workflow,
        &artifacts,
        &claimed,
        NextTransitionInput {
            now: Utc::now(),
            next_target: Some("Decide"),
            end: false,
            output_json: serde_json::json!({
                "exit_code": 0,
                "structured_output": {
                    "verdict": "x".repeat(17 * 1024),
                },
            }),
            use_output_revision: false,
            pending_artifacts: &[],
        },
    )
    .await
    .unwrap_err();

    assert!(
        matches!(
            err,
            RunStoreError::InvalidTransition { ref reason }
                if reason.contains("field `structured_output` exceeds the 16384 byte transition limit")
        ),
        "unexpected error: {err:?}"
    );
}
