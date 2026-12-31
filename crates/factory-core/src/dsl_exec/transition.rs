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
mod tests;
