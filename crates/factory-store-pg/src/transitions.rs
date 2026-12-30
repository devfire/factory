use std::time::Duration;

use chrono::{DateTime, Utc};
use factory_core::error::RunStoreError;
use factory_core::ids::{ApprovalId, RevisionId, RunId, StateName, TaskId};
use factory_core::model::{
    ApprovalBinding, CostUsd, IdempotencyPolicy, RunEventKind, RunLimits, RunStatus, TaskStatus,
};
use factory_core::ports::{CompleteTaskTransition, NextRunAction};
use factory_dsl::TaskErrorCode;
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use crate::PgStore;
use crate::artifacts::insert_artifact_tx;
use crate::db::{
    checked_deadline, decode_json, insert_workflow_task_tx, map_sqlx_err, push_event_tx,
    set_run_status_tx,
};
use crate::fence::fence_task_tx;
use crate::mapping::{RunBudgetsRow, encode_run_status};

pub(crate) struct RunMetricsDelta {
    pub(crate) run_id: RunId,
    pub(crate) active_seconds_delta: i64,
    /// Whether this delta is a budgeted state transition (`complete_task`).
    /// Fail/retry debits spend and active time without consuming the
    /// `max_transitions` budget or inflating `transitions_count`.
    pub(crate) count_transition: bool,
}

impl RunMetricsDelta {
    pub(crate) fn try_new(
        run_id: RunId,
        active_seconds_delta: u64,
        count_transition: bool,
    ) -> Result<Self, RunStoreError> {
        let active_seconds_delta =
            i64::try_from(active_seconds_delta).map_err(|_| RunStoreError::InvalidTransition {
                reason: format!("active_seconds_delta out of range: {active_seconds_delta}"),
            })?;
        Ok(Self {
            run_id,
            active_seconds_delta,
            count_transition,
        })
    }
}

pub(crate) struct UpdatedRunBudgets {
    limits: RunLimits,
    active_seconds: u64,
    cost_usd: CostUsd,
}

impl PgStore {
    // Cohesive single-transaction fenced task completion; splitting it would fragment the atomic SQL flow.
    #[allow(clippy::too_many_lines)]
    pub(crate) async fn complete_task_fenced_inner(
        &self,
        transition: CompleteTaskTransition,
        now: DateTime<Utc>,
    ) -> Result<(), RunStoreError> {
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;

        let task_row = fence_task_tx(
            &mut tx,
            transition.fence.task_id,
            &transition.fence.lease_owner,
            transition.fence.lease_epoch,
        )
        .await?;

        // Derive `run_id` from the locked task row (never trust the
        // caller-supplied id) so artifacts/events/metrics cannot be
        // written against a different run than the task's own.
        let run_id = RunId::from_uuid(task_row.run_id);
        let state_name = task_row.state_name;
        let prev_input_rev = task_row.input_revision_id;

        for artifact in &transition.artifacts {
            insert_artifact_tx(&mut tx, run_id, transition.fence.task_id, artifact, now).await?;
        }

        let output_rev_id = if let Some(new_rev) = transition.output_revision {
            let rev_id = RevisionId::new();
            sqlx::query(
                "INSERT INTO workspace_revisions ( \
                    id, run_id, repo_url, base_commit_sha, revision_ref, \
                    parent_revision_id, created_by_task_id, created_at \
                 ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
            )
            .bind(rev_id.as_uuid())
            .bind(run_id.as_uuid())
            .bind(&new_rev.repo_url)
            .bind(new_rev.base_commit_sha.as_str())
            .bind(&new_rev.revision_ref)
            .bind(new_rev.parent_revision_id.map(|r| r.as_uuid()))
            .bind(transition.fence.task_id.as_uuid())
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx_err)?;
            Some(rev_id.as_uuid())
        } else {
            None
        };

        sqlx::query(
            "UPDATE workflow_tasks \
             SET status = 'succeeded', output_json = $1, output_revision_id = $2, \
                 lease_owner = NULL, lease_expires_at = NULL, updated_at = $3 \
             WHERE id = $4",
        )
        .bind(&transition.output_json)
        .bind(output_rev_id)
        .bind(now)
        .bind(transition.fence.task_id.as_uuid())
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        // Persist change_request_url only when this step produced a non-empty URL
        // (`COALESCE` ensures subsequent tasks after `git_publish` never erase it).
        let published_cr_url = transition
            .output_json
            .get("change_request_url")
            .and_then(serde_json::Value::as_str)
            .filter(|url| !url.trim().is_empty());
        if let Some(cr_url) = published_cr_url {
            sqlx::query(
                "UPDATE workflow_runs \
                 SET change_request_url = COALESCE($1, change_request_url), updated_at = $2 \
                 WHERE id = $3",
            )
            .bind(cr_url)
            .bind(now)
            .bind(run_id.as_uuid())
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx_err)?;
        }

        push_event_tx(
            &mut tx,
            run_id,
            Some(transition.fence.task_id),
            RunEventKind::StepCompleted,
            serde_json::json!({ "state_name": state_name }),
            now,
        )
        .await?;

        let metrics = RunMetricsDelta::try_new(run_id, transition.active_seconds_delta, true)?;
        let budgets = apply_run_metrics_tx(&mut tx, &metrics, now).await?;
        let has_more_work = matches!(
            transition.next,
            NextRunAction::ScheduleTask { .. } | NextRunAction::WaitForApproval { .. }
        );

        if let Some(reason) = check_post_step_budgets(&budgets, has_more_work) {
            fail_run_budget_exceeded_tx(&mut tx, run_id, transition.fence.task_id, &reason, now)
                .await?;
            tx.commit().await.map_err(map_sqlx_err)?;
            return Ok(());
        }

        match transition.next {
            NextRunAction::ScheduleTask {
                state_name: next_state,
                idempotency_policy,
                input_json,
                use_output_revision,
            } => {
                let existing_visits: i32 = sqlx::query_scalar(
                    "SELECT COUNT(*)::int AS cnt FROM workflow_tasks \
                     WHERE run_id = $1 AND state_name = $2",
                )
                .bind(metrics.run_id.as_uuid())
                .bind(next_state.as_str())
                .fetch_one(&mut *tx)
                .await
                .map_err(map_sqlx_err)?;
                let repairs_used = u32::try_from(existing_visits).unwrap_or(u32::MAX);
                if repairs_used > budgets.limits.max_repair_iterations() {
                    let reason = format!(
                        "max_repair_iterations exceeded for state `{next_state}` ({repairs_used} > {})",
                        budgets.limits.max_repair_iterations()
                    );
                    fail_run_budget_exceeded_tx(
                        &mut tx,
                        run_id,
                        transition.fence.task_id,
                        &reason,
                        now,
                    )
                    .await?;
                    tx.commit().await.map_err(map_sqlx_err)?;
                    return Ok(());
                }

                let next_rev = if use_output_revision {
                    output_rev_id.or(prev_input_rev)
                } else {
                    prev_input_rev
                };
                schedule_next_task_tx(
                    &mut tx,
                    metrics.run_id,
                    &next_state,
                    idempotency_policy,
                    next_rev,
                    input_json,
                    now,
                )
                .await?;
            }
            NextRunAction::WaitForApproval {
                state_name: gate_state,
                binding,
                prompt,
                timeout,
                use_output_revision,
            } => {
                let gate_rev = if use_output_revision {
                    output_rev_id.or(prev_input_rev)
                } else {
                    prev_input_rev
                };
                enter_approval_wait_tx(
                    &mut tx,
                    metrics.run_id,
                    &gate_state,
                    gate_rev,
                    binding,
                    &prompt,
                    timeout,
                    now,
                )
                .await?;
            }
            NextRunAction::FinishRun { status } => {
                if !status.is_terminal() {
                    return Err(RunStoreError::InvalidTransition {
                        reason: format!("FinishRun requires a terminal status, got {status:?}"),
                    });
                }
                finish_run_tx(
                    &mut tx,
                    metrics.run_id,
                    transition.fence.task_id,
                    &status,
                    now,
                )
                .await?;
            }
        }

        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(())
    }
}

pub(crate) async fn apply_run_metrics_tx(
    tx: &mut Transaction<'_, Postgres>,
    metrics: &RunMetricsDelta,
    now: DateTime<Utc>,
) -> Result<UpdatedRunBudgets, RunStoreError> {
    let row = sqlx::query_as::<_, RunBudgetsRow>(
        "UPDATE workflow_runs \
         SET transitions_count = transitions_count + (CASE WHEN $3 THEN 1 ELSE 0 END), \
             active_seconds = active_seconds + $1, \
             updated_at = $2 \
         WHERE id = $4 \
         RETURNING limits_json, active_seconds, cost_usd",
    )
    .bind(metrics.active_seconds_delta)
    .bind(now)
    .bind(metrics.count_transition)
    .bind(metrics.run_id.as_uuid())
    .fetch_one(&mut **tx)
    .await
    .map_err(map_sqlx_err)?;

    let limits: RunLimits = decode_json(row.limits_json, "workflow_run", "limits_json")?;

    Ok(UpdatedRunBudgets {
        limits,
        active_seconds: u64::try_from(row.active_seconds).map_err(|_| RunStoreError::Decode {
            entity: "workflow_run",
            message: format!("negative active_seconds: {}", row.active_seconds),
            source: None,
        })?,
        cost_usd: CostUsd::try_from_micros(row.cost_usd)?,
    })
}

pub(crate) fn check_post_step_budgets(
    budgets: &UpdatedRunBudgets,
    has_more_work: bool,
) -> Option<String> {
    let max_cost = budgets.limits.max_cost_usd();
    if budgets.cost_usd > max_cost || (has_more_work && budgets.cost_usd >= max_cost) {
        return Some(format!(
            "max_cost_usd exceeded ({} / {})",
            budgets.cost_usd, max_cost
        ));
    }
    let max_active = budgets.limits.max_active_seconds();
    if budgets.active_seconds > max_active
        || (has_more_work && budgets.active_seconds >= max_active)
    {
        return Some(format!(
            "max_active_seconds exceeded ({} / {})",
            budgets.active_seconds, max_active
        ));
    }
    None
}

pub(crate) async fn fail_run_budget_exceeded_tx(
    tx: &mut Transaction<'_, Postgres>,
    run_id: RunId,
    task_id: TaskId,
    reason: &str,
    now: DateTime<Utc>,
) -> Result<(), RunStoreError> {
    let status = RunStatus::Failed {
        error_code: TaskErrorCode::BudgetExceeded.name().to_owned(),
        message: reason.to_owned(),
    };
    finish_run_tx(tx, run_id, task_id, &status, now).await
}

#[allow(clippy::too_many_arguments)]
/// Counts prior visits to `next_state` and inserts the next task for it.
///
/// The single definition shared by normal transitions
/// ([`schedule_next_task_tx`]), entering an approval gate
/// ([`enter_approval_wait_tx`]), and leaving one
/// (`approvals::schedule_ready_next_tx`): every `#283` duplication of the
/// count-visits-and-insert sequence had drifted apart (different visit
/// indexes halved repair-loop budgets, gate-to-gate created two tasks).
pub(crate) async fn insert_state_task_tx(
    tx: &mut Transaction<'_, Postgres>,
    task_id: TaskId,
    run_id: RunId,
    next_state: &StateName,
    status: TaskStatus,
    policy: IdempotencyPolicy,
    next_rev: Option<Uuid>,
    input_json: serde_json::Value,
    now: DateTime<Utc>,
) -> Result<TaskId, RunStoreError> {
    let existing_visits: i32 = sqlx::query_scalar(
        "SELECT COUNT(*)::int AS cnt FROM workflow_tasks \
         WHERE run_id = $1 AND state_name = $2",
    )
    .bind(run_id.as_uuid())
    .bind(next_state.as_str())
    .fetch_one(&mut **tx)
    .await
    .map_err(map_sqlx_err)?;
    insert_workflow_task_tx(
        tx,
        task_id,
        run_id,
        next_state,
        existing_visits.saturating_add(1),
        status,
        policy,
        next_rev,
        input_json,
        now,
    )
    .await?;
    Ok(task_id)
}

async fn schedule_next_task_tx(
    tx: &mut Transaction<'_, Postgres>,
    run_id: RunId,
    next_state: &StateName,
    policy: IdempotencyPolicy,
    next_rev: Option<Uuid>,
    input_json: serde_json::Value,
    now: DateTime<Utc>,
) -> Result<(), RunStoreError> {
    insert_state_task_tx(
        tx,
        TaskId::new(),
        run_id,
        next_state,
        TaskStatus::Ready,
        policy,
        next_rev,
        input_json,
        now,
    )
    .await?;

    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn enter_approval_wait_tx(
    tx: &mut Transaction<'_, Postgres>,
    run_id: RunId,
    gate_state: &StateName,
    prev_input_rev: Option<Uuid>,
    binding: ApprovalBinding,
    prompt: &str,
    timeout: Duration,
    now: DateTime<Utc>,
) -> Result<(), RunStoreError> {
    let approval_id = ApprovalId::new();
    let gate_task_id = TaskId::new();
    let expires_at = checked_deadline(now, timeout, "approval")?;

    insert_state_task_tx(
        tx,
        gate_task_id,
        run_id,
        gate_state,
        TaskStatus::WaitingApproval,
        IdempotencyPolicy::SafeToRepeat,
        prev_input_rev,
        serde_json::json!({ "approval_id": approval_id }),
        now,
    )
    .await?;

    sqlx::query(
        "INSERT INTO approval_requests ( \
            id, run_id, task_id, plan_artifact_id, plan_sha256, \
            base_commit_sha, workflow_sha256, prompt, status, created_at, expires_at \
         ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'pending', $9, $10)",
    )
    .bind(approval_id.as_uuid())
    .bind(run_id.as_uuid())
    .bind(gate_task_id.as_uuid())
    .bind(binding.plan_artifact_id.as_uuid())
    .bind(binding.plan_sha256.as_str())
    .bind(binding.base_commit_sha.as_str())
    .bind(binding.workflow_sha256.as_str())
    .bind(prompt)
    .bind(now)
    .bind(expires_at)
    .execute(&mut **tx)
    .await
    .map_err(map_sqlx_err)?;

    if !set_run_status_tx(tx, run_id, &RunStatus::WaitingApproval { approval_id }, now).await? {
        return Err(RunStoreError::InvalidTransition {
            reason: format!("run {run_id} already finished"),
        });
    }

    push_event_tx(
        tx,
        run_id,
        Some(gate_task_id),
        RunEventKind::ApprovalRequested,
        serde_json::json!({
            "approval_id": approval_id,
            "plan_artifact_id": binding.plan_artifact_id,
            "plan_sha256": binding.plan_sha256.as_str(),
        }),
        now,
    )
    .await?;

    Ok(())
}

pub(crate) async fn finish_run_tx(
    tx: &mut Transaction<'_, Postgres>,
    run_id: RunId,
    task_id: TaskId,
    status: &RunStatus,
    now: DateTime<Utc>,
) -> Result<(), RunStoreError> {
    if !set_run_status_tx(tx, run_id, status, now).await? {
        return Ok(());
    }

    // Carry the terminal status' detail (a failed run's error_code and
    // message) on the event too: the status alone cannot tell a budget
    // stop from a bug (#468).
    let (status_str, detail) = encode_run_status(status);
    let mut payload = serde_json::json!({ "status": status_str });
    if let Some(object) = payload.as_object_mut()
        && let Some(detail_object) = detail.as_object()
    {
        for (key, value) in detail_object {
            object.insert(key.clone(), value.clone());
        }
    }

    push_event_tx(
        tx,
        run_id,
        Some(task_id),
        RunEventKind::RunCompleted,
        payload,
        now,
    )
    .await?;

    Ok(())
}
