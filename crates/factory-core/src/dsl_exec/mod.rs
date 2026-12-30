mod choice_fields;
mod publication;
mod request;
pub mod review_context;
mod transition;

pub use publication::check_bare_url_publication;
pub use request::build_task_harness_request;
pub use review_context::{
    EffectiveCommand, WorkflowReviewContext, build_workflow_review_context,
    build_workflow_review_context_existing, render_workflow_review_context,
};
pub use transition::{
    NextTransitionInput, build_wait_for_approval_action, matching_catch_rule,
    matching_catch_target, matching_retry_policy, resolve_next_action,
};

use crate::error::{DomainError, SharedStoreError};
use crate::ids::{Sha256Hex, StateName};
use crate::model::IdempotencyPolicy;
use factory_dsl::{StateDef, WorkflowDef};

/// Parses and validates a workflow YAML string, returning its AST and canonical SHA-256 digest.
///
/// # Errors
///
/// Returns `SharedStoreError::Domain(DomainError::InvalidWorkflow)` when `yaml` fails DSL
/// parsing/validation or canonical hashing, and propagates `DomainError` from
/// `Sha256Hex::parse` if the canonical digest is not valid lowercase hex.
pub fn parse_workflow(yaml: &str) -> Result<(WorkflowDef, Sha256Hex), SharedStoreError> {
    parsed_workflow(yaml, false)
}

/// Parses a workflow YAML string that was already accepted when written
/// (historical snapshot, older revision), with
/// [`factory_dsl::parse_and_validate_existing`]: structural rules apply,
/// harness output-limit completeness does not. Use for read/display paths
/// only — never for accepting new definitions.
///
/// # Errors
///
/// Returns `SharedStoreError::Domain(DomainError::InvalidWorkflow)` when `yaml` fails DSL
/// parsing/validation or canonical hashing, and propagates `DomainError` from
/// `Sha256Hex::parse` if the canonical digest is not valid lowercase hex.
pub fn parse_workflow_existing(yaml: &str) -> Result<(WorkflowDef, Sha256Hex), SharedStoreError> {
    parsed_workflow(yaml, true)
}

fn parsed_workflow(
    yaml: &str,
    existing: bool,
) -> Result<(WorkflowDef, Sha256Hex), SharedStoreError> {
    let parsed = if existing {
        factory_dsl::parse_and_validate_existing(yaml)
    } else {
        factory_dsl::parse_and_validate(yaml)
    };
    let def = parsed.map_err(|err| {
        SharedStoreError::Domain(DomainError::InvalidWorkflow {
            reason: err.to_string(),
        })
    })?;
    let hex = factory_dsl::canonical_sha256(&def).map_err(|err| {
        SharedStoreError::Domain(DomainError::InvalidWorkflow {
            reason: err.to_string(),
        })
    })?;
    let sha = Sha256Hex::parse(&hex)?;
    Ok((def, sha))
}

/// Refuses a run whose `command` state would execute nothing: a state with
/// no `argv` needs the run's `verify_command`, and there is no factory
/// default command.
///
/// # Errors
///
/// Returns `SharedStoreError::Domain(DomainError::InvalidWorkflow)` naming the
/// first such state.
pub fn check_command_states_have_command(
    workflow: &WorkflowDef,
    verify_command: &[String],
) -> Result<(), SharedStoreError> {
    if !verify_command.is_empty() {
        return Ok(());
    }
    for (name, state) in &workflow.states {
        let StateDef::Task(task) = state else {
            continue;
        };
        let factory_dsl::TaskAction::Command(action) = &task.action else {
            continue;
        };
        if action.argv.is_empty() {
            return Err(SharedStoreError::Domain(DomainError::InvalidWorkflow {
                reason: format!(
                    "state `{name}`: command step has no argv and the run has no verify_command \\
                     (no factory default command)"
                ),
            }));
        }
    }
    Ok(())
}

/// Returns the initial state name and idempotency policy for a validated workflow.
///
/// # Errors
///
/// Returns `SharedStoreError::Domain(DomainError::InvalidWorkflow)` when `workflow.start_at`
/// is absent from `workflow.states`, and propagates `DomainError` from
/// `StateName::parse` if the start state name is not a valid identifier.
pub fn initial_state_for(
    workflow: &WorkflowDef,
) -> Result<(StateName, IdempotencyPolicy), SharedStoreError> {
    let start_state = workflow.states.get(&workflow.start_at).ok_or_else(|| {
        SharedStoreError::Domain(DomainError::InvalidWorkflow {
            reason: format!("start_at `{}` missing from states", workflow.start_at),
        })
    })?;
    let name = StateName::parse(&workflow.start_at)?;
    let policy = IdempotencyPolicy::from_dsl(start_state.effective_idempotency());
    Ok((name, policy))
}

/// Resolves the next state name and idempotency policy when an approval gate is decided.
///
/// # Errors
///
/// Returns `SharedStoreError::InvalidTransition` when `gate_state_name` is not a
/// `wait_for_approval` state, `SharedStoreError::Domain(DomainError::InvalidWorkflow)`
/// when the approve/reject target is missing from the workflow, and propagates
/// `DomainError` from `StateName::parse` for an invalid target name.
pub fn approval_decision_target(
    workflow: &WorkflowDef,
    gate_state_name: &str,
    approved: bool,
) -> Result<(StateName, IdempotencyPolicy), SharedStoreError> {
    let Some(StateDef::WaitForApproval(wait)) = workflow.states.get(gate_state_name) else {
        return Err(SharedStoreError::InvalidTransition {
            reason: format!(
                "state `{gate_state_name}` is not a wait_for_approval state in workflow `{}`",
                workflow.name
            ),
        });
    };
    let target_name = if approved {
        wait.on_approve.as_str()
    } else {
        wait.on_reject.as_str()
    };
    let target_state = workflow.states.get(target_name).ok_or_else(|| {
        SharedStoreError::Domain(DomainError::InvalidWorkflow {
            reason: format!("approval target state `{target_name}` missing from workflow"),
        })
    })?;
    Ok((
        StateName::parse(target_name)?,
        IdempotencyPolicy::from_dsl(target_state.effective_idempotency()),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ids::ExternalExecutionId;
    use crate::model::HarnessCommand;
    use crate::test_support::{StubArtifactStore, StubRunQueryStore, test_claimed_task};
    use chrono::Utc;
    use std::collections::BTreeMap;
    use std::time::Duration;

    struct DummyStore;
    impl StubRunQueryStore for DummyStore {}
    impl StubArtifactStore for DummyStore {}

    #[tokio::test]
    async fn command_env_propagates_to_harness_request() {
        let yaml = "version: \"1\"\nname: cmd\ndefault_max_output_bytes: 1048576\nstart_at: Verify\nstates:\n  Verify:\n    type: task\n    action:\n      kind: command\n      env:\n        PYTHONPATH: src\n      argv: [\"python3\", \"-m\", \"unittest\"]\n    end: true\n";
        let (def, _) = parse_workflow(yaml).unwrap();
        let StateDef::Task(task_state) = def.states.get("Verify").unwrap() else {
            panic!("expected task state");
        };
        let claimed = test_claimed_task(Utc::now());
        let ext_id = ExternalExecutionId::parse("exec-1").unwrap();
        let req = build_task_harness_request(
            Duration::from_secs(60),
            &DummyStore,
            &DummyStore,
            &claimed,
            def.default_max_output_bytes,
            task_state,
            &ext_id,
        )
        .await
        .unwrap();
        let HarnessCommand::Command {
            argv,
            env,
            max_output_bytes,
        } = req.command
        else {
            panic!("expected command");
        };
        assert_eq!(max_output_bytes.get(), 1_048_576);
        assert_eq!(argv, vec!["python3", "-m", "unittest"]);
        assert_eq!(
            env,
            BTreeMap::from([("PYTHONPATH".to_owned(), "src".to_owned())])
        );
    }

    #[tokio::test]
    async fn review_task_receives_bound_workflow_and_effective_commands() {
        // Issue #78 regression shape: the plan assumed PYTHONPATH=src but
        // the bound Verify command does not set it; the reviewer input must
        // show that exact argv/env and the bound workflow SHA.
        let yaml = "version: \"1\"\nname: rev\ndefault_max_output_bytes: 1048576\nstart_at: Review\nstates:\n  Review:\n    type: task\n    action:\n      kind: omp_yolo\n      model: openrouter/meta/muse-ember-1.1\n      prompt: \"review sha={{run.workflow_sha256}}\"\n      include_workflow_snapshot: true\n    next: Verify\n  Verify:\n    type: task\n    action:\n      kind: command\n      argv: [\"python3\", \"-m\", \"unittest\", \"discover\", \"-s\", \"tests\"]\n    end: true\n";
        let (def, sha) = parse_workflow(yaml).unwrap();
        let StateDef::Task(task_state) = def.states.get("Review").unwrap() else {
            panic!("expected task state");
        };
        let mut claimed = test_claimed_task(Utc::now());
        claimed.run.workflow_yaml = yaml.to_owned();
        claimed.run.workflow_sha256 = sha.clone();
        let req = build_task_harness_request(
            Duration::from_secs(60),
            &DummyStore,
            &DummyStore,
            &claimed,
            def.default_max_output_bytes,
            task_state,
            &ExternalExecutionId::parse("exec-2").unwrap(),
        )
        .await
        .unwrap();
        let files: Vec<(String, String)> = req
            .input_files
            .iter()
            .map(|(p, b)| (p.as_str().clone(), String::from_utf8_lossy(b).into_owned()))
            .collect();
        let review = files
            .iter()
            .find(|(p, _)| p == "workflow-review.md")
            .map(|(_, b)| b.as_str())
            .expect("workflow-review.md injected");
        assert!(review.contains(&format!("workflow_sha256: {sha}")));
        assert!(review.contains("[\"python3\",\"-m\",\"unittest\",\"discover\",\"-s\",\"tests\"]"));
        assert!(!review.contains("\"PYTHONPATH\""));
        assert!(files.iter().any(|(p, b)| p == "workflow.yaml" && b == yaml));
        let crate::model::HarnessCommand::OmpYolo { prompt, .. } = req.command else {
            panic!("expected omp_yolo");
        };
        assert!(prompt.contains(&sha.to_string()));
    }

    #[test]
    fn bare_command_state_is_refused_without_verify_command() {
        // Issue #281: no factory default command.
        let yaml = "version: \"1\"\nname: bare\nstart_at: Verify\ndefault_max_output_bytes: 1024\nstates:\n  Verify:\n    type: task\n    action:\n      kind: command\n    end: true\n";
        let (def, _) = parse_workflow(yaml).unwrap();
        let err = check_command_states_have_command(&def, &[]).unwrap_err();
        assert!(err.to_string().contains("`Verify`"), "{err}");
        assert!(check_command_states_have_command(&def, &["python3".to_owned()]).is_ok());
    }
}
