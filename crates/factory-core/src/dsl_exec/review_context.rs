//! Host-generated review context for a run's bound workflow revision.
//!
//! Reviewers (an LLM review state or a human at an approval gate) otherwise
//! see only the plan text, while the commands that will actually execute
//! live in the workflow definition. This module derives, on the host, the
//! exact effective command argv/env for every `command` state of the run's
//! snapshotted workflow, so a plan that assumes e.g. `PYTHONPATH=src` can be
//! flagged when the effective verification command does not set it.

use std::collections::BTreeMap;

use factory_dsl::{CommandAction, StateDef, TaskAction, WorkflowDef};

use crate::error::{DomainError, SharedStoreError};
use crate::ids::Sha256Hex;
use crate::model::WorkflowRun;

pub use factory_dsl::{WORKFLOW_REVIEW_PATH, WORKFLOW_SNAPSHOT_PATH};

/// One `command` state resolved exactly as the worker will execute it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectiveCommand {
    pub state_name: String,
    pub argv: Vec<String>,
    pub env: BTreeMap<String, String>,
}

/// The bound workflow revision and its effective commands, for reviewers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkflowReviewContext {
    pub workflow_name: String,
    pub workflow_sha256: Sha256Hex,
    pub workflow_revision: Option<u32>,
    pub workflow_yaml: String,
    pub effective_commands: Vec<EffectiveCommand>,
}

/// Resolves the argv a `command` state will execute: its own `argv`, else
/// the run's `verify_command`. `None` when neither source provides one;
/// there is no factory default. Single source for both execution
/// ([`super::request`]) and review, so they cannot drift.
#[must_use]
pub fn resolve_command_argv(action: &CommandAction, run: &WorkflowRun) -> Option<Vec<String>> {
    if !action.argv.is_empty() {
        Some(action.argv.clone())
    } else if !run.verify_command.is_empty() {
        Some(run.verify_command.clone())
    } else {
        None
    }
}

/// Resolves the env a `command` state will execute: the run's snapshotted
/// repository environment underlying the state's own `env`, minus the
/// Factory-reserved names the sandbox never forwards, so the resolved env
/// is exactly what the worker will execute (and what reviewers see).
#[must_use]
pub fn resolve_command_env(action: &CommandAction, run: &WorkflowRun) -> BTreeMap<String, String> {
    let mut merged = run.environment.clone();
    merged.extend(action.env.clone());
    merged.retain(|name, _| !factory_dsl::is_reserved_env_name(name));
    merged
}

/// Builds the review context for `run`, failing closed when the snapshotted
/// YAML no longer hashes to the run's bound `workflow_sha256`.
///
/// # Errors
///
/// Returns `SharedStoreError::Domain(DomainError::InvalidWorkflow)` when the
/// snapshotted YAML fails to parse/validate or its canonical SHA-256 does
/// not match the bound SHA.
pub fn build_workflow_review_context(
    run: &WorkflowRun,
) -> Result<WorkflowReviewContext, SharedStoreError> {
    review_context(run, false)
}

/// Builds the review context for a historical `run` snapshot on a
/// read/display path: the snapshot was already accepted when written, so
/// it is parsed with [`super::parse_workflow_existing`] and a validation
/// rule tightened since then cannot make an older run's plan unreadable.
/// Still fails closed on a hash mismatch.
///
/// # Errors
///
/// Returns `SharedStoreError::Domain(DomainError::InvalidWorkflow)` when the
/// snapshotted YAML fails to parse/validate-existing or its canonical
/// SHA-256 does not match the bound SHA.
pub fn build_workflow_review_context_existing(
    run: &WorkflowRun,
) -> Result<WorkflowReviewContext, SharedStoreError> {
    review_context(run, true)
}

fn review_context(
    run: &WorkflowRun,
    existing: bool,
) -> Result<WorkflowReviewContext, SharedStoreError> {
    let parsed = if existing {
        super::parse_workflow_existing(&run.workflow_yaml)
    } else {
        super::parse_workflow(&run.workflow_yaml)
    };
    let (def, sha) = parsed?;
    if sha != run.workflow_sha256 {
        return Err(SharedStoreError::Domain(DomainError::InvalidWorkflow {
            reason: format!(
                "workflow snapshot sha256 {sha} does not match bound workflow_sha256 {}",
                run.workflow_sha256
            ),
        }));
    }
    Ok(WorkflowReviewContext {
        workflow_name: def.name.clone(),
        workflow_sha256: run.workflow_sha256.clone(),
        workflow_revision: run.workflow_revision,
        workflow_yaml: run.workflow_yaml.clone(),
        effective_commands: effective_commands(&def, run),
    })
}

/// Every `command` state of `def`, in state-name order, resolved against `run`.
#[must_use]
pub fn effective_commands(def: &WorkflowDef, run: &WorkflowRun) -> Vec<EffectiveCommand> {
    def.states
        .iter()
        .filter_map(|(name, state)| {
            let StateDef::Task(task) = state else {
                return None;
            };
            let TaskAction::Command(action) = &task.action else {
                return None;
            };
            Some(EffectiveCommand {
                state_name: name.clone(),
                argv: resolve_command_argv(action, run).unwrap_or_default(),
                env: resolve_command_env(action, run),
            })
        })
        .collect()
}

/// Renders the context as the `workflow-review.md` input file. Values are
/// JSON-encoded so argv/env boundaries are unambiguous to the reviewer.
#[must_use]
pub fn render_workflow_review_context(ctx: &WorkflowReviewContext) -> String {
    let mut out = String::new();
    out.push_str("# Effective workflow under review\n\n- workflow: ");
    out.push_str(&ctx.workflow_name);
    out.push_str("\n- workflow_sha256: ");
    out.push_str(ctx.workflow_sha256.as_str());
    if let Some(revision) = ctx.workflow_revision {
        out.push_str("\n- workflow_revision: ");
        out.push_str(&revision.to_string());
    }
    out.push('\n');
    out.push_str(
        "\nThe snapshot at /in/workflow.yaml is the exact revision bound to this run. \
         Compare every command, argument, and environment variable the plan assumes \
         (for example a PYTHONPATH or test-discovery flag) against the effective \
         commands below. A mismatch is a blocking finding.\n",
    );
    out.push_str("\n## Effective commands\n");
    if ctx.effective_commands.is_empty() {
        out.push_str("\n(no command states in this workflow)\n");
    }
    for cmd in &ctx.effective_commands {
        // Serializing plain strings/maps to JSON cannot fail.
        let argv = serde_json::to_string(&cmd.argv).unwrap_or_else(|_| "[]".to_owned());
        let env = serde_json::to_string(&cmd.env).unwrap_or_else(|_| "{}".to_owned());
        out.push_str("\n### ");
        out.push_str(&cmd.state_name);
        out.push_str("\n\n- argv: `");
        out.push_str(&argv);
        out.push_str("`\n- env: `");
        out.push_str(&env);
        out.push_str("`\n");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::test_claimed_task;
    use chrono::Utc;

    const YAML: &str = "\
version: \"1\"
name: review-fixture
start_at: Review
default_max_output_bytes: 1024
states:
  Review:
    type: task
    action:
      kind: omp_yolo
      model: openrouter/meta/muse-ember-1.1
      prompt: review
      include_workflow_snapshot: true
    next: Verify
  Verify:
    type: task
    action:
      kind: command
      argv: [python3, -m, unittest, discover, -s, tests]
    end: true
";

    fn run_with_yaml(yaml: &str) -> WorkflowRun {
        let mut run = test_claimed_task(Utc::now()).run;
        run.workflow_yaml = yaml.to_owned();
        let (_, sha) = crate::dsl_exec::parse_workflow(yaml).unwrap();
        run.workflow_sha256 = sha;
        run
    }

    #[test]
    fn regression_issue_78_bare_verify_command_is_shown_without_pythonpath() {
        // The plan in run 0099298a assumed `PYTHONPATH=src`; the effective
        // command below is what the reviewer must see to flag the mismatch.
        let run = run_with_yaml(YAML);
        let ctx = build_workflow_review_context(&run).unwrap();
        assert_eq!(ctx.workflow_sha256, run.workflow_sha256);
        let rendered = render_workflow_review_context(&ctx);
        assert!(
            rendered.contains(
                "argv: `[\"python3\",\"-m\",\"unittest\",\"discover\",\"-s\",\"tests\"]`"
            )
        );
        assert!(rendered.contains("env: `{}`"));
        assert!(!rendered.contains("\"PYTHONPATH\""));
    }

    #[test]
    fn effective_command_includes_state_env_and_run_fallback() {
        let yaml = YAML.replace(
            "      argv: [python3, -m, unittest, discover, -s, tests]\n",
            "      env: {PYTHONPATH: src}\n",
        );
        let mut run = run_with_yaml(&yaml);
        run.verify_command = vec!["python3".into(), "-m".into(), "unittest".into()];
        run.environment.insert("CI".to_owned(), "true".to_owned());
        let ctx = build_workflow_review_context(&run).unwrap();
        let [cmd] = ctx.effective_commands.as_slice() else {
            panic!("expected exactly one command state");
        };
        assert_eq!(cmd.argv, run.verify_command);
        assert_eq!(cmd.env.get("PYTHONPATH").map(String::as_str), Some("src"));
        assert_eq!(cmd.env.get("CI").map(String::as_str), Some("true"));
        assert!(render_workflow_review_context(&ctx).contains("PYTHONPATH"));
    }

    #[test]
    fn tampered_snapshot_fails_closed() {
        let mut run = run_with_yaml(YAML);
        run.workflow_yaml = YAML.replace("review-fixture", "other-name   ");
        assert!(build_workflow_review_context(&run).is_err());
    }

    #[test]
    fn existing_snapshot_without_output_limits_stays_readable() {
        // Persisted before output limits became mandatory: strict parsing
        // refuses it, the lenient read path keeps the plan readable (#545).
        let yaml = YAML.replace("default_max_output_bytes: 1024\n", "");
        let mut run = test_claimed_task(Utc::now()).run;
        run.workflow_yaml = yaml.clone();
        let (_, sha) = crate::dsl_exec::parse_workflow_existing(&yaml).unwrap();
        run.workflow_sha256 = sha;
        assert!(build_workflow_review_context(&run).is_err());
        let ctx = build_workflow_review_context_existing(&run).unwrap();
        assert_eq!(ctx.workflow_name, "review-fixture");
        run.workflow_yaml = yaml.replace("review-fixture", "other-name   ");
        assert!(build_workflow_review_context_existing(&run).is_err());
    }
}
