use super::choice_fields::restore_choice_fields;
use crate::error::RunStoreError;
use crate::identity::AuthContext;
use crate::ids::{ArtifactId, RelativeArtifactPath, Sha256Hex, StateName};
use crate::model::{ApprovalBinding, ClaimedTask, IdempotencyPolicy, RetryPolicy, RunStatus};
use crate::ports::{ArtifactStore, NewArtifact, NextRunAction};
use chrono::{DateTime, Utc};
use factory_dsl::{
    CatchRule, ChoiceState, ERROR_CODE_WILDCARD, RetryRule, StateDef, TaskErrorCode, TaskState,
    WaitForApprovalState, WorkflowDef,
};
use std::collections::HashSet;
use std::io::{self, Write};
use std::time::Duration;

const MAX_TRANSITION_FIELD_BYTES: usize = 16 * 1024;
const MAX_CATCH_MESSAGE_BYTES: usize = 2 * 1024;

const METADATA_KEYS: &[&str] = &[
    "output_revision_ref",
    "output_commit_sha",
    "change_request_url",
    "approval_id",
    "binding",
    "approval_feedback",
    "rejected_approval_id",
    "error_code",
    "caught_from",
];

/// Transition target parameters passed into [`resolve_next_action`].
pub struct NextTransitionInput<'a> {
    pub now: DateTime<Utc>,
    pub next_target: Option<&'a str>,
    pub end: bool,
    pub output_json: serde_json::Value,
    pub use_output_revision: bool,
    pub pending_artifacts: &'a [NewArtifact],
}

/// Resolves the [`NextRunAction`] for a state transition (`next` target or `end: true`).
///
/// # Errors
///
/// Returns `RunStoreError::InvalidTransition` when neither `next` nor `end` is set or
/// the next state is unknown, propagates artifact-store errors while resolving a
/// `wait_for_approval` plan artifact, and propagates `DomainError` from
/// `StateName::parse` for an invalid target name.
pub async fn resolve_next_action(
    workflow: &WorkflowDef,
    artifacts: &dyn ArtifactStore,
    claimed: &ClaimedTask,
    input: NextTransitionInput<'_>,
) -> Result<NextRunAction, RunStoreError> {
    if input.end {
        return Ok(NextRunAction::FinishRun {
            status: RunStatus::Succeeded,
        });
    }
    let Some(target_name) = input.next_target else {
        return Err(RunStoreError::InvalidTransition {
            reason: format!(
                "state `{}` has neither `next` nor `end`",
                claimed.task.state_name
            ),
        });
    };
    let target_state =
        workflow
            .states
            .get(target_name)
            .ok_or_else(|| RunStoreError::InvalidTransition {
                reason: format!("unknown next state `{target_name}`"),
            })?;

    match target_state {
        StateDef::WaitForApproval(wait) => {
            build_wait_for_approval_action(
                artifacts,
                claimed,
                input.now,
                StateName::parse(target_name)?,
                wait,
                input.pending_artifacts,
                input.use_output_revision,
            )
            .await
        }
        StateDef::Task(_)
        | StateDef::Choice(_)
        | StateDef::Pass(_)
        | StateDef::Succeed(_)
        | StateDef::Fail(_) => Ok(NextRunAction::ScheduleTask {
            state_name: StateName::parse(target_name)?,
            idempotency_policy: IdempotencyPolicy::from_dsl(target_state.effective_idempotency()),
            input_json: build_transition_input(
                workflow,
                target_name,
                target_state,
                &input.output_json,
                input.pending_artifacts,
            )?,
            use_output_revision: input.use_output_revision,
        }),
    }
}

/// Resolves a `wait_for_approval` state's plan artifact and constructs [`NextRunAction::WaitForApproval`].
///
/// # Errors
///
/// Propagates artifact-store errors and returns `RunStoreError::InvalidTransition`
/// or `RunStoreError::Domain` when the plan artifact path is invalid or missing.
pub async fn build_wait_for_approval_action(
    artifacts: &dyn ArtifactStore,
    claimed: &ClaimedTask,
    now: DateTime<Utc>,
    state_name: StateName,
    wait: &WaitForApprovalState,
    pending_artifacts: &[NewArtifact],
    use_output_revision: bool,
) -> Result<NextRunAction, RunStoreError> {
    let (plan_artifact_id, plan_sha256) = find_artifact_ref_by_path(
        artifacts,
        claimed.tenant_id,
        claimed.run.id,
        &wait.plan_artifact,
        pending_artifacts,
    )
    .await?;
    let binding = ApprovalBinding {
        plan_artifact_id,
        plan_sha256,
        base_commit_sha: claimed.run.base_commit_sha.clone(),
        workflow_sha256: claimed.run.workflow_sha256.clone(),
    };
    // An approval timeout past the run's wall-clock deadline would be
    // silently cut short (the run ends first), so clamp it to the time
    // actually remaining; expires_at then matches what the operator sees.
    let remaining = claimed
        .run
        .wall_clock_deadline_at
        .signed_duration_since(now)
        .to_std()
        .unwrap_or_default();
    Ok(NextRunAction::WaitForApproval {
        state_name,
        binding,
        prompt: wait.prompt.clone(),
        timeout: Duration::from_secs(wait.timeout_secs).min(remaining),
        use_output_revision,
    })
}

fn error_equals_matches(patterns: &[String], error_code: TaskErrorCode) -> bool {
    patterns
        .iter()
        .any(|pattern| pattern == ERROR_CODE_WILDCARD || pattern == error_code.name())
}

/// Finds the first matching [`RetryRule`] for `error_code` and converts it into a [`RetryPolicy`].
#[must_use]
pub fn matching_retry_policy(
    rules: &[RetryRule],
    error_code: TaskErrorCode,
) -> Option<RetryPolicy> {
    let rule = rules
        .iter()
        .find(|r| error_equals_matches(&r.error_equals, error_code))?;
    Some(RetryPolicy {
        max_attempts: rule.max_attempts,
        initial_interval: Duration::from_secs(rule.initial_interval_secs),
        max_interval: Duration::from_secs(rule.max_interval_secs),
        backoff_multiplier: rule.backoff_rate,
    })
}

/// Finds the first matching [`CatchRule`] for `error_code`.
#[must_use]
pub fn matching_catch_rule(
    task_state: &TaskState,
    error_code: TaskErrorCode,
) -> Option<&CatchRule> {
    task_state
        .catch
        .iter()
        .find(|rule| error_equals_matches(&rule.error_equals, error_code))
}

/// Finds the first matching `Catch` target state for `error_code`.
#[must_use]
pub fn matching_catch_target(task_state: &TaskState, error_code: TaskErrorCode) -> Option<&str> {
    matching_catch_rule(task_state, error_code).map(|rule| rule.next.as_str())
}

/// Builds a compact, bounded `input_json` for the target state, excluding raw
/// `stdout`. Choice and Pass targets receive the complete bounded input, so a
/// field needed by a later Choice is not lost at this hop. Returns an error
/// when a field referenced by a Choice had to be dropped for exceeding the
/// per-field byte limit, rather than silently taking the Choice default.
///
/// # Errors
///
/// Returns `RunStoreError::InvalidTransition` when a Choice-referenced field
/// present in `source` exceeds [`MAX_TRANSITION_FIELD_BYTES`].
fn build_transition_input(
    workflow: &WorkflowDef,
    target_name: &str,
    target_state: &StateDef,
    source: &serde_json::Value,
    pending_artifacts: &[NewArtifact],
) -> Result<serde_json::Value, RunStoreError> {
    let mut out = serde_json::Map::new();

    if let Some(src) = source.as_object() {
        for &key in METADATA_KEYS {
            copy_bounded_field(src, key, &mut out);
        }
        if let Some(msg) = src.get("message").and_then(serde_json::Value::as_str) {
            out.insert(
                "message".to_owned(),
                serde_json::Value::String(truncate_utf8(msg, MAX_CATCH_MESSAGE_BYTES)),
            );
        }
    }

    if let Some(refs) = artifact_refs_value(pending_artifacts) {
        out.insert("artifacts".to_owned(), refs);
    } else if let Some(src) = source.as_object() {
        copy_bounded_field(src, "artifacts", &mut out);
    }

    if let Some(src) = source.as_object() {
        match target_state {
            StateDef::Choice(_) | StateDef::Pass(_) => {
                // Forward every bounded field except those handled above or
                // deliberately excluded, so downstream states can read fields
                // this state does not need.
                for key in src.keys() {
                    if !matches!(
                        key.as_str(),
                        "stdout" | "visit_index" | "message" | "artifacts"
                    ) {
                        copy_bounded_field(src, key, &mut out);
                    }
                }
                let downstream_choices = collect_downstream_choices(workflow, target_name);
                if !downstream_choices.is_empty() {
                    restore_choice_fields(
                        &downstream_choices,
                        src,
                        pending_artifacts,
                        &mut out,
                        MAX_TRANSITION_FIELD_BYTES,
                    )?;
                }
            }
            StateDef::Succeed(_) => {
                copy_bounded_field(src, "exit_code", &mut out);
                copy_bounded_field(src, "structured_output", &mut out);
            }
            StateDef::Task(_) | StateDef::Fail(_) | StateDef::WaitForApproval(_) => {}
        }
    }

    Ok(serde_json::Value::Object(out))
}

/// Collects every `ChoiceState` reachable from `start_name` through
/// pass-through states (`Pass` without a replacement `result`, and `Choice`
/// branches) without traversing into states that produce a new output.
fn collect_downstream_choices<'a>(
    workflow: &'a WorkflowDef,
    start_name: &'a str,
) -> Vec<&'a ChoiceState> {
    let mut choices = Vec::new();
    let mut visited = HashSet::new();
    let mut stack = vec![start_name];
    while let Some(name) = stack.pop() {
        if !visited.insert(name) {
            continue;
        }
        let Some(state) = workflow.states.get(name) else {
            continue;
        };
        match state {
            StateDef::Choice(choice) => {
                choices.push(choice);
                if let Some(default) = choice.default.as_deref() {
                    stack.push(default);
                }
                for rule in choice.choices.iter().rev() {
                    stack.push(rule.next.as_str());
                }
            }
            StateDef::Pass(pass) if pass.result.is_none() => {
                if let Some(next) = pass.next.as_deref() {
                    stack.push(next);
                }
            }
            StateDef::Pass(_)
            | StateDef::Task(_)
            | StateDef::WaitForApproval(_)
            | StateDef::Succeed(_)
            | StateDef::Fail(_) => {}
        }
    }
    choices
}

fn copy_bounded_field(
    src: &serde_json::Map<String, serde_json::Value>,
    key: &str,
    out: &mut serde_json::Map<String, serde_json::Value>,
) {
    if let Some(val) = src.get(key)
        && !val.is_null()
        && fits_byte_limit(val, MAX_TRANSITION_FIELD_BYTES)
    {
        out.insert(key.to_owned(), val.clone());
    }
}

fn artifact_refs_value(pending_artifacts: &[NewArtifact]) -> Option<serde_json::Value> {
    if pending_artifacts.is_empty() {
        return None;
    }
    let refs = pending_artifacts
        .iter()
        .map(|artifact| {
            serde_json::json!({
                "id": artifact.id(),
                "logical_path": artifact.logical_path().as_str(),
                "sha256": artifact.sha256(),
            })
        })
        .collect();
    Some(serde_json::Value::Array(refs))
}

struct BoundedCounter {
    remaining: usize,
}

impl Write for BoundedCounter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.len() > self.remaining {
            return Err(io::Error::other("byte limit exceeded"));
        }
        self.remaining -= buf.len();
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub(super) fn fits_byte_limit(value: &serde_json::Value, max_bytes: usize) -> bool {
    let mut counter = BoundedCounter {
        remaining: max_bytes,
    };
    serde_json::to_writer(&mut counter, value).is_ok()
}

fn truncate_utf8(s: &str, max_bytes: usize) -> String {
    crate::text::truncate_bytes(s, max_bytes).to_owned()
}

async fn find_artifact_ref_by_path(
    artifacts: &dyn ArtifactStore,
    tenant_id: uuid::Uuid,
    run_id: crate::ids::RunId,
    path_str: &str,
    pending_artifacts: &[NewArtifact],
) -> Result<(ArtifactId, Sha256Hex), RunStoreError> {
    let rel = RelativeArtifactPath::parse(path_str)?;
    if let Some(found) = pending_artifacts
        .iter()
        .rev()
        .find(|a| a.logical_path() == &rel)
    {
        return Ok((found.id(), found.sha256().clone()));
    }
    let auth = AuthContext::system_for_tenant(tenant_id);
    let summaries = artifacts.list_artifact_summaries(&auth, run_id).await?;
    let summary = summaries
        .iter()
        .rev()
        .find(|s| s.logical_path == rel)
        .ok_or_else(|| RunStoreError::InvalidTransition {
            reason: format!("wait_for_approval artifact `{path_str}` was not produced"),
        })?;
    Ok((summary.id, summary.sha256.clone()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{StubArtifactStore, test_claimed_task};
    use chrono::Utc;

    struct EmptyArtifacts;
    impl StubArtifactStore for EmptyArtifacts {}

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn implement_to_verify_drops_raw_stdout_and_envelopes_while_choice_keeps_verdict() {
        let yaml = include_str!("../../../../examples/plan-review-loop.yaml");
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
        let yaml = include_str!("../../../../examples/plan-review-loop.yaml");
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
}
