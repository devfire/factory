use super::WorkerDeps;
use super::outcome::{TaskCompletion, complete_claimed, fail_claimed, fail_claimed_on_permanent};
use super::task_exec;
use crate::dsl_exec;
use crate::error::StoreError;
use crate::ids::RelativeArtifactPath;
use crate::model::{ApprovalBinding, ClaimedTask, CostUsd, RunStatus, TaskStatus};
use crate::ports::NextRunAction;
use factory_dsl::{ChoiceState, PassState, StateDef, WaitForApprovalState, WorkflowDef};
use std::time::Duration;
use tokio_util::sync::CancellationToken;

/// Validates transition budgets and workflow definitions, then dispatches a claimed task by state type.
pub(super) async fn execute_claimed_task(
    deps: &WorkerDeps,
    claimed: ClaimedTask,
    cancel: CancellationToken,
) -> Result<(), StoreError> {
    let state_name = claimed.task.state_name.clone();

    // Enforce run budgets before executing.
    if let Some(reason) = pre_dispatch_budget_exceeded(&claimed) {
        return fail_claimed(
            deps.store.as_ref(),
            &claimed,
            TaskStatus::Failed,
            "BudgetExceeded",
            reason,
            CostUsd::ZERO,
            0,
            deps.clock.now(),
        )
        .await;
    }

    let (workflow, _) = match dsl_exec::parse_workflow(&claimed.run.workflow_yaml) {
        Ok(parsed) => parsed,
        Err(err) => {
            return fail_claimed(
                deps.store.as_ref(),
                &claimed,
                TaskStatus::Failed,
                "InvalidWorkflow",
                err.to_string(),
                CostUsd::ZERO,
                0,
                deps.clock.now(),
            )
            .await;
        }
    };

    let Some(state_def) = workflow.states.get(state_name.as_str()) else {
        return fail_claimed(
            deps.store.as_ref(),
            &claimed,
            TaskStatus::Failed,
            "UnknownState",
            format!("unsupported state `{state_name}`"),
            CostUsd::ZERO,
            0,
            deps.clock.now(),
        )
        .await;
    };

    match state_def {
        StateDef::Task(task_state) => {
            task_exec::execute_dsl_task_state(deps, &claimed, &workflow, task_state, cancel).await
        }
        StateDef::Pass(pass) => execute_pass_state(deps, &claimed, &workflow, pass).await,
        StateDef::Choice(choice) => execute_choice_state(deps, &claimed, &workflow, choice).await,
        StateDef::WaitForApproval(wait) => {
            execute_wait_for_approval_state(deps, &claimed, wait).await
        }
        StateDef::Succeed(_) => {
            complete_claimed(
                deps.store.as_ref(),
                &claimed,
                TaskCompletion {
                    output_json: claimed.task.input_json.clone(),
                    output_revision: None,
                    artifacts: Vec::new(),
                    cost_delta_usd: CostUsd::ZERO,
                    active_seconds_delta: 0,
                    llm_debits: Vec::new(),
                    next: NextRunAction::FinishRun {
                        status: RunStatus::Succeeded,
                    },
                },
                deps.clock.now(),
            )
            .await
        }
        StateDef::Fail(fail) => {
            fail_claimed(
                deps.store.as_ref(),
                &claimed,
                TaskStatus::Failed,
                &fail.error_code,
                fail.cause.clone(),
                CostUsd::ZERO,
                0,
                deps.clock.now(),
            )
            .await
        }
    }
}

fn pre_dispatch_budget_exceeded(claimed: &ClaimedTask) -> Option<String> {
    let limits = &claimed.run.limits;
    if claimed.run.transitions_count >= limits.max_transitions() {
        return Some("max_transitions exceeded".to_owned());
    }
    if claimed.task.visit_index.saturating_sub(1) > limits.max_repair_iterations() {
        return Some(format!(
            "max_repair_iterations exceeded for state `{}` (visit {} > {})",
            claimed.task.state_name,
            claimed.task.visit_index,
            limits.max_repair_iterations().saturating_add(1)
        ));
    }
    if claimed.run.active_seconds >= limits.max_active_seconds() {
        return Some(format!(
            "max_active_seconds exceeded ({} >= {})",
            claimed.run.active_seconds,
            limits.max_active_seconds()
        ));
    }
    if claimed.run.cost_usd >= limits.max_cost_usd() {
        return Some(format!(
            "max_cost_usd exceeded ({} >= {})",
            claimed.run.cost_usd,
            limits.max_cost_usd()
        ));
    }
    None
}

async fn execute_pass_state(
    deps: &WorkerDeps,
    claimed: &ClaimedTask,
    workflow: &WorkflowDef,
    pass: &PassState,
) -> Result<(), StoreError> {
    let output_json = pass
        .result
        .clone()
        .unwrap_or_else(|| claimed.task.input_json.clone());
    let next = match dsl_exec::resolve_next_action(
        workflow,
        deps.artifacts.as_ref(),
        claimed,
        dsl_exec::NextTransitionInput {
            next_target: pass.next.as_deref(),
            end: pass.end,
            output_json: output_json.clone(),
            use_output_revision: false,
            pending_artifacts: &[],
        },
    )
    .await
    {
        Ok(next) => next,
        Err(err) => {
            return fail_claimed_on_permanent(
                deps.store.as_ref(),
                claimed,
                CostUsd::ZERO,
                0,
                deps.clock.now(),
                err,
            )
            .await;
        }
    };
    complete_claimed(
        deps.store.as_ref(),
        claimed,
        TaskCompletion {
            output_json,
            output_revision: None,
            artifacts: Vec::new(),
            cost_delta_usd: CostUsd::ZERO,
            active_seconds_delta: 0,
            llm_debits: Vec::new(),
            next,
        },
        deps.clock.now(),
    )
    .await
}

async fn execute_choice_state(
    deps: &WorkerDeps,
    claimed: &ClaimedTask,
    workflow: &WorkflowDef,
    choice: &ChoiceState,
) -> Result<(), StoreError> {
    let ctx = {
        let mut ctx = claimed.task.input_json.clone();
        if let Some(obj) = ctx.as_object_mut() {
            obj.insert(
                "visit_index".to_owned(),
                serde_json::json!(claimed.task.visit_index),
            );
        }
        ctx
    };
    match factory_dsl::eval_choice(claimed.task.state_name.as_str(), choice, &ctx) {
        Ok(target) => {
            let next = match dsl_exec::resolve_next_action(
                workflow,
                deps.artifacts.as_ref(),
                claimed,
                dsl_exec::NextTransitionInput {
                    next_target: Some(&target),
                    end: false,
                    output_json: claimed.task.input_json.clone(),
                    use_output_revision: false,
                    pending_artifacts: &[],
                },
            )
            .await
            {
                Ok(next) => next,
                Err(err) => {
                    return fail_claimed_on_permanent(
                        deps.store.as_ref(),
                        claimed,
                        CostUsd::ZERO,
                        0,
                        deps.clock.now(),
                        err,
                    )
                    .await;
                }
            };
            complete_claimed(
                deps.store.as_ref(),
                claimed,
                TaskCompletion {
                    output_json: serde_json::json!({ "chosen": target }),
                    output_revision: None,
                    artifacts: Vec::new(),
                    cost_delta_usd: CostUsd::ZERO,
                    active_seconds_delta: 0,
                    llm_debits: Vec::new(),
                    next,
                },
                deps.clock.now(),
            )
            .await
        }
        Err(err) => {
            fail_claimed(
                deps.store.as_ref(),
                claimed,
                TaskStatus::Failed,
                "NoMatchingChoice",
                err.to_string(),
                CostUsd::ZERO,
                0,
                deps.clock.now(),
            )
            .await
        }
    }
}

async fn execute_wait_for_approval_state(
    deps: &WorkerDeps,
    claimed: &ClaimedTask,
    wait: &WaitForApprovalState,
) -> Result<(), StoreError> {
    let auth = crate::identity::AuthContext::system_for_tenant(claimed.tenant_id);
    let summaries = match deps
        .artifacts
        .list_artifact_summaries(&auth, claimed.run.id)
        .await
    {
        Ok(summaries) => summaries,
        Err(err) => {
            return fail_claimed_on_permanent(
                deps.store.as_ref(),
                claimed,
                CostUsd::ZERO,
                0,
                deps.clock.now(),
                err,
            )
            .await;
        }
    };
    let rel = match RelativeArtifactPath::parse(&wait.plan_artifact) {
        Ok(rel) => rel,
        Err(err) => {
            return fail_claimed_on_permanent(
                deps.store.as_ref(),
                claimed,
                CostUsd::ZERO,
                0,
                deps.clock.now(),
                err.into(),
            )
            .await;
        }
    };
    let Some(summary) = summaries.iter().rev().find(|s| s.logical_path == rel) else {
        return fail_claimed(
            deps.store.as_ref(),
            claimed,
            TaskStatus::Failed,
            "MissingArtifact",
            format!(
                "wait_for_approval artifact `{}` not found",
                wait.plan_artifact
            ),
            CostUsd::ZERO,
            0,
            deps.clock.now(),
        )
        .await;
    };
    let binding = ApprovalBinding {
        plan_artifact_id: summary.id,
        plan_sha256: summary.sha256.clone(),
        base_commit_sha: claimed.run.base_commit_sha.clone(),
        workflow_sha256: claimed.run.workflow_sha256.clone(),
    };
    let next = NextRunAction::WaitForApproval {
        state_name: claimed.task.state_name.clone(),
        binding,
        prompt: wait.prompt.clone(),
        timeout: Duration::from_secs(wait.timeout_secs),
    };
    complete_claimed(
        deps.store.as_ref(),
        claimed,
        TaskCompletion {
            output_json: serde_json::json!({}),
            output_revision: None,
            artifacts: Vec::new(),
            cost_delta_usd: CostUsd::ZERO,
            active_seconds_delta: 0,
            llm_debits: Vec::new(),
            next,
        },
        deps.clock.now(),
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ids::{LeaseEpoch, RunId, Sha256Hex, StateName, TaskId, WorkerId};
    use crate::model::{
        IdempotencyPolicy, RunLimits, RunStatus, TaskStatus, WorkflowRun, WorkflowTask,
    };
    use chrono::Utc;

    fn claimed(limits: RunLimits, active_seconds: u64, cost_usd: CostUsd) -> ClaimedTask {
        let now = Utc::now();
        let run_id = RunId::new();
        let run = WorkflowRun {
            id: run_id,
            tenant_id: uuid::Uuid::nil(),
            workflow_id: None,
            workflow_revision: None,
            workflow_name: "test".to_owned(),
            workflow_yaml: "version: \"1\"\n".to_owned(),
            workflow_sha256: Sha256Hex::digest_bytes(b"yaml"),
            repo_url: "https://example.invalid/repo.git".to_owned(),
            base_commit_sha: "deadbeef".to_owned(),
            prompt: "noop".to_owned(),
            verify_command: Vec::new(),
            status: RunStatus::Running,
            limits,
            transitions_count: 0,
            active_seconds,
            cost_usd,
            created_at: now,
            updated_at: now,
            wall_clock_deadline_at: now + chrono::Duration::hours(1),
        };
        let task = WorkflowTask {
            id: TaskId::new(),
            run_id,
            state_name: StateName::parse("Done").unwrap(),
            visit_index: 1,
            status: TaskStatus::Running,
            idempotency_policy: IdempotencyPolicy::SafeToRepeat,
            input_revision_id: None,
            output_revision_id: None,
            input_json: serde_json::json!({}),
            output_json: None,
            lease_owner: None,
            lease_epoch: LeaseEpoch::from_i64(1),
            lease_expires_at: None,
            next_run_at: None,
            created_at: now,
            updated_at: now,
        };
        ClaimedTask {
            tenant_id: uuid::Uuid::nil(),
            run,
            task,
            input_revision: None,
            lease_owner: WorkerId::parse("worker-1.prod").unwrap(),
            lease_epoch: LeaseEpoch::from_i64(1),
        }
    }

    #[test]
    fn budget_at_limit_blocks_dispatch() {
        let limits = RunLimits::new(50, 10, 3, CostUsd::from_usd_whole(25), 7200, 172_800).unwrap();
        // Just below both limits: dispatch proceeds.
        let below = claimed(limits.clone(), 7199, CostUsd::from_usd_whole(24));
        assert!(pre_dispatch_budget_exceeded(&below).is_none());
        // At the limits nothing further can be billed, so dispatch stops —
        // consistent with max_transitions (>=) and the post-step check.
        let at_active = pre_dispatch_budget_exceeded(&claimed(limits.clone(), 7200, CostUsd::ZERO));
        assert!(at_active.as_deref().unwrap().contains("max_active_seconds"));
        let at_cost =
            pre_dispatch_budget_exceeded(&claimed(limits, 0, CostUsd::from_usd_whole(25)));
        assert!(at_cost.as_deref().unwrap().contains("max_cost_usd"));
    }
}
