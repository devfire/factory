use crate::error::StoreError;
use crate::identity::AuthContext;
use crate::ids::{ArtifactId, RelativeArtifactPath, Sha256Hex, StateName};
use crate::model::{ApprovalBinding, ClaimedTask, IdempotencyPolicy, RetryPolicy, RunStatus};
use crate::ports::{ArtifactStore, NewArtifact, NextRunAction};
use factory_dsl::{
    CatchRule, ChoiceCondition, ChoiceState, RetryRule, StateDef, TaskState, WaitForApprovalState,
    WorkflowDef,
};
use std::collections::BTreeSet;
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
/// Returns `StoreError::InvalidTransition` when neither `next` nor `end` is set or
/// the next state is unknown, propagates artifact-store errors while resolving a
/// `wait_for_approval` plan artifact, and propagates `DomainError` from
/// `StateName::parse` for an invalid target name.
pub async fn resolve_next_action(
    workflow: &WorkflowDef,
    artifacts: &dyn ArtifactStore,
    claimed: &ClaimedTask,
    input: NextTransitionInput<'_>,
) -> Result<NextRunAction, StoreError> {
    if input.end {
        return Ok(NextRunAction::FinishRun {
            status: RunStatus::Succeeded,
        });
    }
    let Some(target_name) = input.next_target else {
        return Err(StoreError::InvalidTransition {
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
            .ok_or_else(|| StoreError::InvalidTransition {
                reason: format!("unknown next state `{target_name}`"),
            })?;

    match target_state {
        StateDef::WaitForApproval(wait) => {
            build_wait_for_approval_action(
                artifacts,
                claimed,
                StateName::parse(target_name)?,
                wait,
                input.pending_artifacts,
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
                target_state,
                &input.output_json,
                input.pending_artifacts,
            ),
            use_output_revision: input.use_output_revision,
        }),
    }
}

/// Resolves a `wait_for_approval` state's plan artifact and constructs [`NextRunAction::WaitForApproval`].
///
/// # Errors
///
/// Propagates artifact-store errors and returns `StoreError::InvalidTransition`
/// or `StoreError::Domain` when the plan artifact path is invalid or missing.
pub async fn build_wait_for_approval_action(
    artifacts: &dyn ArtifactStore,
    claimed: &ClaimedTask,
    state_name: StateName,
    wait: &WaitForApprovalState,
    pending_artifacts: &[NewArtifact],
) -> Result<NextRunAction, StoreError> {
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
    Ok(NextRunAction::WaitForApproval {
        state_name,
        binding,
        prompt: wait.prompt.clone(),
        timeout: Duration::from_secs(wait.timeout_secs),
    })
}

fn error_equals_matches(patterns: &[String], error_code: &str) -> bool {
    patterns.iter().any(|pattern| {
        pattern == "States.ALL"
            || pattern == error_code
            || (error_code == "VerificationFailed" && pattern == "NonZeroExitCode")
    })
}

/// Finds the first matching [`RetryRule`] for `error_code` and converts it into a [`RetryPolicy`].
#[must_use]
pub fn matching_retry_policy(rules: &[RetryRule], error_code: &str) -> Option<RetryPolicy> {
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
pub fn matching_catch_rule<'a>(
    task_state: &'a TaskState,
    error_code: &str,
) -> Option<&'a CatchRule> {
    task_state
        .catch
        .iter()
        .find(|rule| error_equals_matches(&rule.error_equals, error_code))
}

/// Finds the first matching `Catch` target state for `error_code`.
#[must_use]
pub fn matching_catch_target<'a>(task_state: &'a TaskState, error_code: &str) -> Option<&'a str> {
    matching_catch_rule(task_state, error_code).map(|rule| rule.next.as_str())
}

/// Builds a compact, bounded `input_json` for the target state, excluding raw
/// `stdout` and full agent-message envelopes.
fn build_transition_input(
    target_state: &StateDef,
    source: &serde_json::Value,
    pending_artifacts: &[NewArtifact],
) -> serde_json::Value {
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
    }

    if let Some(src) = source.as_object() {
        match target_state {
            StateDef::Choice(choice) => {
                copy_bounded_field(src, "exit_code", &mut out);
                copy_bounded_field(src, "structured_output", &mut out);
                for key in collect_choice_root_fields(choice) {
                    if !out.contains_key(key)
                        && key != "stdout"
                        && key != "structured_output"
                        && key != "visit_index"
                    {
                        copy_bounded_field(src, key, &mut out);
                    }
                }
            }
            StateDef::Pass(_) | StateDef::Succeed(_) => {
                copy_bounded_field(src, "exit_code", &mut out);
                copy_bounded_field(src, "structured_output", &mut out);
            }
            StateDef::Task(_) | StateDef::Fail(_) | StateDef::WaitForApproval(_) => {}
        }
    }

    serde_json::Value::Object(out)
}

fn copy_bounded_field(
    src: &serde_json::Map<String, serde_json::Value>,
    key: &str,
    out: &mut serde_json::Map<String, serde_json::Value>,
) {
    if let Some(val) = src.get(key)
        && !val.is_null()
        && !is_agent_envelope(val)
        && fits_byte_limit(val, MAX_TRANSITION_FIELD_BYTES)
    {
        out.insert(key.to_owned(), val.clone());
    }
}

fn is_agent_envelope(value: &serde_json::Value) -> bool {
    let Some(obj) = value.as_object() else {
        return false;
    };
    if obj.get("messages").is_some_and(serde_json::Value::is_array) {
        return true;
    }
    matches!(
        obj.get("type").and_then(serde_json::Value::as_str),
        Some(
            "agent_end"
                | "turn_end"
                | "message_start"
                | "message_update"
                | "message_end"
                | "tool_execution_update"
        )
    )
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

fn collect_choice_root_fields(choice: &ChoiceState) -> BTreeSet<&str> {
    let mut fields = BTreeSet::new();
    for rule in &choice.choices {
        collect_condition_root_fields(&rule.condition, &mut fields);
    }
    fields
}

fn collect_condition_root_fields<'a>(
    condition: &'a ChoiceCondition,
    fields: &mut BTreeSet<&'a str>,
) {
    match condition {
        ChoiceCondition::And(items) | ChoiceCondition::Or(items) => {
            for item in items {
                collect_condition_root_fields(item, fields);
            }
        }
        ChoiceCondition::Not(inner) => collect_condition_root_fields(inner, fields),
        ChoiceCondition::StringEquals { variable, .. }
        | ChoiceCondition::NumericEquals { variable, .. }
        | ChoiceCondition::NumericLessThan { variable, .. }
        | ChoiceCondition::NumericGreaterThan { variable, .. }
        | ChoiceCondition::BooleanEquals { variable, .. }
        | ChoiceCondition::IsPresent { variable, .. } => {
            if let Some(root) = variable
                .strip_prefix("$.")
                .and_then(|rest| rest.split('.').next())
                .filter(|seg| !seg.is_empty())
            {
                fields.insert(root);
            }
        }
    }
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

fn fits_byte_limit(value: &serde_json::Value, max_bytes: usize) -> bool {
    let mut counter = BoundedCounter {
        remaining: max_bytes,
    };
    serde_json::to_writer(&mut counter, value).is_ok()
}

fn truncate_utf8(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s.get(..end).unwrap_or_default().to_owned()
}

async fn find_artifact_ref_by_path(
    artifacts: &dyn ArtifactStore,
    tenant_id: uuid::Uuid,
    run_id: crate::ids::RunId,
    path_str: &str,
    pending_artifacts: &[NewArtifact],
) -> Result<(ArtifactId, Sha256Hex), StoreError> {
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
        .ok_or_else(|| StoreError::InvalidTransition {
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
}
