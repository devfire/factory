use std::time::Duration;

use chrono::{DateTime, Utc};
use factory_core::error::StoreError;
use factory_core::ids::{ApprovalId, RevisionId, RunId, StateName, TaskId};
use factory_core::model::{
    ApprovalBinding, CostUsd, IdempotencyPolicy, RunLimits, RunStatus, TaskStatus,
};
use factory_core::ports::{
    CompleteTaskTransition, FailTaskTransition, NextRunAction, ScheduleRetryTransition,
};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use crate::PgStore;
use crate::artifacts::insert_artifact_tx;
use crate::db::{
    checked_deadline, insert_workflow_task_tx, lock_fenced_task_tx, map_sqlx_err, push_event_tx,
    set_run_status_tx,
};
use crate::mapping::{RunBudgetsRow, encode_run_status};

pub(crate) struct RunMetricsDelta {
    pub(crate) run_id: RunId,
    pub(crate) active_seconds_delta: i64,
    pub(crate) cost_delta_usd: CostUsd,
    /// Whether this delta is a budgeted state transition (`complete_task`).
    /// Fail/retry debits spend and active time without consuming the
    /// `max_transitions` budget or inflating `transitions_count`.
    pub(crate) count_transition: bool,
    /// Per-connection known spend debited to `llm_providers` in this
    /// same transaction (issue #52 Phase 2).
    pub(crate) llm_debits: Vec<(uuid::Uuid, CostUsd)>,
}

impl RunMetricsDelta {
    pub(crate) fn try_new(
        run_id: RunId,
        active_seconds_delta: u64,
        cost_delta_usd: CostUsd,
        count_transition: bool,
        llm_debits: Vec<(uuid::Uuid, CostUsd)>,
    ) -> Result<Self, StoreError> {
        let active_seconds_delta =
            i64::try_from(active_seconds_delta).map_err(|_| StoreError::InvalidTransition {
                reason: format!("active_seconds_delta out of range: {active_seconds_delta}"),
            })?;
        Ok(Self {
            run_id,
            active_seconds_delta,
            cost_delta_usd,
            count_transition,
            llm_debits,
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
    pub(crate) async fn complete_task_fenced_impl(
        &self,
        transition: CompleteTaskTransition,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;

        let task_row = lock_fenced_task_tx(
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
            .bind(&new_rev.base_commit_sha)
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

        push_event_tx(
            &mut tx,
            run_id,
            Some(transition.fence.task_id),
            "StepCompleted",
            serde_json::json!({ "state_name": state_name }),
            now,
        )
        .await?;

        let metrics = RunMetricsDelta::try_new(
            run_id,
            transition.active_seconds_delta,
            transition.cost_delta_usd,
            true,
            transition.llm_debits.clone(),
        )?;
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
                    existing_visits,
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
            } => {
                enter_approval_wait_tx(
                    &mut tx,
                    metrics.run_id,
                    &gate_state,
                    prev_input_rev,
                    binding,
                    &prompt,
                    timeout,
                    now,
                )
                .await?;
            }
            NextRunAction::FinishRun { status } => {
                if !status.is_terminal() {
                    return Err(StoreError::InvalidTransition {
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
) -> Result<UpdatedRunBudgets, StoreError> {
    let row = sqlx::query_as::<_, RunBudgetsRow>(
        "UPDATE workflow_runs \
         SET transitions_count = transitions_count + (CASE WHEN $4 THEN 1 ELSE 0 END), \
             active_seconds = active_seconds + $1, \
             cost_usd = cost_usd + $2, updated_at = $3 \
         WHERE id = $5 \
         RETURNING limits_json, active_seconds, cost_usd",
    )
    .bind(metrics.active_seconds_delta)
    .bind(metrics.cost_delta_usd.as_micros())
    .bind(now)
    .bind(metrics.count_transition)
    .bind(metrics.run_id.as_uuid())
    .fetch_one(&mut **tx)
    .await
    .map_err(map_sqlx_err)?;

    // Spend-ceiling ledger (issue #52 Phase 2): debit each pinned
    // connection's known cost atomically with the run debit above.
    // Sort by `connection_id` and aggregate duplicates first, so
    // concurrent completions cannot deadlock on `(A, B)` vs `(B, A)`
    // `llm_providers` row locks (and a repeated connection is debited
    // in a single UPDATE).
    let mut debits: Vec<(uuid::Uuid, CostUsd)> = metrics
        .llm_debits
        .iter()
        .copied()
        .filter(|(_, cost)| !cost.is_zero())
        .collect();
    debits.sort_by_key(|(connection_id, _)| *connection_id);
    let mut aggregated: Vec<(uuid::Uuid, CostUsd)> = Vec::with_capacity(debits.len());
    for (connection_id, cost) in debits {
        if let Some((last_id, total)) = aggregated.last_mut()
            && *last_id == connection_id
        {
            *total = total.checked_add(cost).ok_or_else(|| StoreError::Backend {
                message: format!("llm debit overflow for connection {connection_id}"),
                source: None,
            })?;
        } else {
            aggregated.push((connection_id, cost));
        }
    }
    for (connection_id, cost) in &aggregated {
        sqlx::query(
            "UPDATE llm_providers \
             SET spent_micros_usd = spent_micros_usd + $1, updated_at = $3 \
             WHERE id = $2",
        )
        .bind(cost.as_micros())
        .bind(connection_id)
        .bind(now)
        .execute(&mut **tx)
        .await
        .map_err(map_sqlx_err)?;
    }

    let limits: RunLimits =
        serde_json::from_value(row.limits_json).map_err(|e| StoreError::Decode {
            entity: "workflow_run",
            message: format!("invalid limits_json: {e}"),
            source: Some(Box::new(e)),
        })?;

    Ok(UpdatedRunBudgets {
        limits,
        active_seconds: u64::try_from(row.active_seconds).map_err(|_| StoreError::Decode {
            entity: "workflow_run",
            message: format!("negative active_seconds: {}", row.active_seconds),
            source: None,
        })?,
        cost_usd: CostUsd::try_from_micros(row.cost_usd)?,
    })
}

fn check_post_step_budgets(budgets: &UpdatedRunBudgets, has_more_work: bool) -> Option<String> {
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

async fn fail_run_budget_exceeded_tx(
    tx: &mut Transaction<'_, Postgres>,
    run_id: RunId,
    task_id: TaskId,
    reason: &str,
    now: DateTime<Utc>,
) -> Result<(), StoreError> {
    let status = RunStatus::Failed {
        error_code: "BudgetExceeded".to_owned(),
        message: reason.to_owned(),
    };
    finish_run_tx(tx, run_id, task_id, &status, now).await
}

#[allow(clippy::too_many_arguments)]
async fn schedule_next_task_tx(
    tx: &mut Transaction<'_, Postgres>,
    run_id: RunId,
    next_state: &StateName,
    existing_visits: i32,
    policy: IdempotencyPolicy,
    next_rev: Option<Uuid>,
    input_json: serde_json::Value,
    now: DateTime<Utc>,
) -> Result<(), StoreError> {
    let next_task_id = TaskId::new();
    insert_workflow_task_tx(
        tx,
        next_task_id,
        run_id,
        next_state,
        existing_visits.saturating_add(1),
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
async fn enter_approval_wait_tx(
    tx: &mut Transaction<'_, Postgres>,
    run_id: RunId,
    gate_state: &StateName,
    prev_input_rev: Option<Uuid>,
    binding: ApprovalBinding,
    prompt: &str,
    timeout: Duration,
    now: DateTime<Utc>,
) -> Result<(), StoreError> {
    let approval_id = ApprovalId::new();
    let gate_task_id = TaskId::new();
    let expires_at = checked_deadline(now, timeout, "approval")?;

    let existing_visits: i32 = sqlx::query_scalar(
        "SELECT COUNT(*)::int AS cnt FROM workflow_tasks \
         WHERE run_id = $1 AND state_name = $2",
    )
    .bind(run_id.as_uuid())
    .bind(gate_state.as_str())
    .fetch_one(&mut **tx)
    .await
    .map_err(map_sqlx_err)?;

    insert_workflow_task_tx(
        tx,
        gate_task_id,
        run_id,
        gate_state,
        existing_visits.saturating_add(1),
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
    .bind(&binding.base_commit_sha)
    .bind(binding.workflow_sha256.as_str())
    .bind(prompt)
    .bind(now)
    .bind(expires_at)
    .execute(&mut **tx)
    .await
    .map_err(map_sqlx_err)?;

    set_run_status_tx(tx, run_id, &RunStatus::WaitingApproval { approval_id }, now).await?;

    push_event_tx(
        tx,
        run_id,
        Some(gate_task_id),
        "ApprovalRequested",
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

async fn finish_run_tx(
    tx: &mut Transaction<'_, Postgres>,
    run_id: RunId,
    task_id: TaskId,
    status: &RunStatus,
    now: DateTime<Utc>,
) -> Result<(), StoreError> {
    set_run_status_tx(tx, run_id, status, now).await?;

    push_event_tx(
        tx,
        run_id,
        Some(task_id),
        "RunCompleted",
        serde_json::json!({ "status": encode_run_status(status).0 }),
        now,
    )
    .await?;

    Ok(())
}

impl PgStore {
    pub(crate) async fn fail_task_fenced_impl(
        &self,
        failure: FailTaskTransition,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;

        // Update the fenced task row and derive `run_id` from it so the
        // caller-supplied run id cannot redirect run metrics/events.
        let owner_run_id: Uuid = sqlx::query_scalar(
            "UPDATE workflow_tasks \
             SET status = $1, lease_owner = NULL, lease_expires_at = NULL, updated_at = $2 \
             WHERE id = $3 AND status = 'running' AND lease_owner = $4 AND lease_epoch = $5 \
             RETURNING run_id",
        )
        .bind(failure.task_status.as_db_str())
        .bind(now)
        .bind(failure.fence.task_id.as_uuid())
        .bind(failure.fence.lease_owner.as_str())
        .bind(failure.fence.lease_epoch.as_i64())
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx_err)?
        .ok_or(StoreError::StaleLease {
            task_id: failure.fence.task_id,
            expected: failure.fence.lease_epoch,
        })?;
        let run_id = RunId::from_uuid(owner_run_id);

        // Debit spend and active time observed before the failure so a
        // terminally failed attempt is not free.
        if failure.cost_delta_usd > CostUsd::ZERO
            || failure.active_seconds_delta > 0
            || !failure.llm_debits.is_empty()
        {
            let metrics = RunMetricsDelta::try_new(
                run_id,
                failure.active_seconds_delta,
                failure.cost_delta_usd,
                false,
                failure.llm_debits.clone(),
            )?;
            let _budgets = apply_run_metrics_tx(&mut tx, &metrics, now).await?;
        }

        // Only a genuine task failure fails the run. `OutcomeUnknown`
        // (worker-shutdown reconciliation) leaves the run untouched, per
        // the task_exec contract: shutdown is not a task failure.
        if matches!(failure.task_status, TaskStatus::Failed) {
            set_run_status_tx(
                &mut tx,
                run_id,
                &RunStatus::Failed {
                    error_code: failure.error_code.clone(),
                    message: failure.message.clone(),
                },
                now,
            )
            .await?;
        }

        push_event_tx(
            &mut tx,
            run_id,
            Some(failure.fence.task_id),
            "TaskFailed",
            serde_json::json!({
                "task_status": failure.task_status.as_db_str(),
                "error_code": failure.error_code,
                "message": failure.message,
            }),
            now,
        )
        .await?;

        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(())
    }

    pub(crate) async fn schedule_retry_fenced_impl(
        &self,
        retry: ScheduleRetryTransition,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;

        // Update the fenced task row and derive `run_id` from it so the
        // caller-supplied run id cannot redirect run metrics/events.
        let owner_run_id: Uuid = sqlx::query_scalar(
            "UPDATE workflow_tasks SET status = 'retry_scheduled', lease_owner = NULL, \
             lease_expires_at = NULL, next_run_at = $1, updated_at = $2 \
             WHERE id = $3 AND status = 'running' AND lease_owner = $4 AND lease_epoch = $5 \
             RETURNING run_id",
        )
        .bind(retry.next_run_at)
        .bind(now)
        .bind(retry.fence.task_id.as_uuid())
        .bind(retry.fence.lease_owner.as_str())
        .bind(retry.fence.lease_epoch.as_i64())
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx_err)?
        .ok_or(StoreError::StaleLease {
            task_id: retry.fence.task_id,
            expected: retry.fence.lease_epoch,
        })?;
        let run_id = RunId::from_uuid(owner_run_id);

        push_event_tx(
            &mut tx,
            run_id,
            Some(retry.fence.task_id),
            "TaskRetryScheduled",
            serde_json::json!({
                "next_run_at": retry.next_run_at,
                "error_code": retry.error_code,
                "message": retry.message,
            }),
            now,
        )
        .await?;

        // Debit spend and active time observed before the failure (e.g.
        // proxy-tracked LLM cost on a timed-out attempt) so retries are
        // not free (issue #83: per-connection debits are now carried on
        // the transition instead of dropped).
        if retry.cost_delta_usd > CostUsd::ZERO
            || retry.active_seconds_delta > 0
            || !retry.llm_debits.is_empty()
        {
            let metrics = RunMetricsDelta::try_new(
                run_id,
                retry.active_seconds_delta,
                retry.cost_delta_usd,
                false,
                retry.llm_debits.clone(),
            )?;
            let budgets = apply_run_metrics_tx(&mut tx, &metrics, now).await?;
            // A retry that already blew the run budget must fail the run
            // now (issue #83), not schedule another paid attempt.
            if let Some(reason) = check_post_step_budgets(&budgets, true) {
                fail_run_budget_exceeded_tx(&mut tx, run_id, retry.fence.task_id, &reason, now)
                    .await?;
            }
        }

        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(())
    }
}
