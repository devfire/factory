use std::time::Duration;

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use factory_core::error::StoreError;
use factory_core::ids::{ApprovalId, RevisionId, RunId, StateName, TaskId};
use factory_core::model::{ApprovalBinding, CostUsd, IdempotencyPolicy, RunLimits, RunStatus};
use factory_core::ports::{
    CompleteTaskTransition, FailTaskTransition, NextRunAction, ScheduleRetryTransition,
};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use crate::PgStore;
use crate::artifacts::insert_artifact_tx;
use crate::db::{map_sqlx_err, push_event_tx};
use crate::mapping::{RunBudgetsRow, TaskStateInputRow, encode_run_status};

struct RunMetricsDelta {
    run_id: RunId,
    active_seconds_delta: i64,
    cost_delta_usd: CostUsd,
}

struct UpdatedRunBudgets {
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

        let task_row = sqlx::query_as::<_, TaskStateInputRow>(
            "SELECT state_name, input_revision_id FROM workflow_tasks \
             WHERE id = $1 AND status = 'running' AND lease_owner = $2 AND lease_epoch = $3 \
             FOR UPDATE",
        )
        .bind(transition.task_id.as_uuid())
        .bind(transition.lease_owner.as_str())
        .bind(transition.lease_epoch.as_i64())
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        let Some(task_row) = task_row else {
            tx.rollback().await.map_err(map_sqlx_err)?;
            return Err(StoreError::StaleLease {
                task_id: transition.task_id,
                expected: transition.lease_epoch,
            });
        };

        let state_name = task_row.state_name;
        let prev_input_rev = task_row.input_revision_id;

        for artifact in &transition.artifacts {
            insert_artifact_tx(&mut tx, transition.run_id, transition.task_id, artifact, now)
                .await?;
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
            .bind(transition.run_id.as_uuid())
            .bind(&new_rev.repo_url)
            .bind(&new_rev.base_commit_sha)
            .bind(&new_rev.revision_ref)
            .bind(new_rev.parent_revision_id.map(|r| r.as_uuid()))
            .bind(transition.task_id.as_uuid())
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
        .bind(transition.task_id.as_uuid())
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        push_event_tx(
            &mut tx,
            transition.run_id,
            Some(transition.task_id),
            "StepCompleted",
            serde_json::json!({ "state_name": state_name }),
            now,
        )
        .await?;

        let metrics = RunMetricsDelta {
            run_id: transition.run_id,
            active_seconds_delta: i64::try_from(transition.active_seconds_delta).unwrap_or(0),
            cost_delta_usd: transition.cost_delta_usd,
        };
        let budgets = apply_run_metrics_tx(&mut tx, &metrics, now).await?;
        let has_more_work = matches!(
            transition.next,
            NextRunAction::ScheduleTask { .. } | NextRunAction::WaitForApproval { .. }
        );

        if let Some(reason) = check_post_step_budgets(&budgets, has_more_work) {
            fail_run_budget_exceeded_tx(&mut tx, transition.run_id, transition.task_id, &reason, now)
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
                        transition.run_id,
                        transition.task_id,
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
                finish_run_tx(&mut tx, metrics.run_id, transition.task_id, &status, now).await?;
            }
        }

        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(())
    }

    pub(crate) async fn fail_task_fenced_impl(
        &self,
        failure: FailTaskTransition,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;

        let updated = sqlx::query(
            "UPDATE workflow_tasks \
             SET status = $1, lease_owner = NULL, lease_expires_at = NULL, updated_at = $2 \
             WHERE id = $3 AND status = 'running' AND lease_owner = $4 AND lease_epoch = $5",
        )
        .bind(failure.task_status.as_db_str())
        .bind(now)
        .bind(failure.task_id.as_uuid())
        .bind(failure.lease_owner.as_str())
        .bind(failure.lease_epoch.as_i64())
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        if updated.rows_affected() == 0 {
            tx.rollback().await.map_err(map_sqlx_err)?;
            return Err(StoreError::StaleLease {
                task_id: failure.task_id,
                expected: failure.lease_epoch,
            });
        }

        let (status_str, detail_json) = encode_run_status(&RunStatus::Failed {
            error_code: failure.error_code.clone(),
            message: failure.message.clone(),
        });
        sqlx::query(
            "UPDATE workflow_runs SET status = $1, status_detail_json = $2, updated_at = $3 \
             WHERE id = $4",
        )
        .bind(status_str)
        .bind(detail_json)
        .bind(now)
        .bind(failure.run_id.as_uuid())
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        push_event_tx(
            &mut tx,
            failure.run_id,
            Some(failure.task_id),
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
        let updated = sqlx::query(
            "UPDATE workflow_tasks SET status = 'retry_scheduled', lease_owner = NULL, \
             lease_expires_at = NULL, next_run_at = $1, updated_at = $2 \
             WHERE id = $3 AND status = 'running' AND lease_owner = $4 AND lease_epoch = $5",
        )
        .bind(retry.next_run_at)
        .bind(now)
        .bind(retry.task_id.as_uuid())
        .bind(retry.lease_owner.as_str())
        .bind(retry.lease_epoch.as_i64())
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        if updated.rows_affected() == 0 {
            tx.rollback().await.map_err(map_sqlx_err)?;
            return Err(StoreError::StaleLease {
                task_id: retry.task_id,
                expected: retry.lease_epoch,
            });
        }

        push_event_tx(
            &mut tx,
            retry.run_id,
            Some(retry.task_id),
            "TaskRetryScheduled",
            serde_json::json!({
                "next_run_at": retry.next_run_at,
                "error_code": retry.error_code,
                "message": retry.message,
            }),
            now,
        )
        .await?;

        // Debit spend observed before the failure (e.g. proxy-tracked LLM
        // cost on a timed-out attempt) so retries are not free.
        if retry.cost_delta_usd > CostUsd::ZERO {
            let metrics = RunMetricsDelta {
                run_id: retry.run_id,
                active_seconds_delta: 0,
                cost_delta_usd: retry.cost_delta_usd,
            };
            let _budgets = apply_run_metrics_tx(&mut tx, &metrics, now).await?;
        }

        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(())
    }
}

async fn apply_run_metrics_tx(
    tx: &mut Transaction<'_, Postgres>,
    metrics: &RunMetricsDelta,
    now: DateTime<Utc>,
) -> Result<UpdatedRunBudgets, StoreError> {
    let row = sqlx::query_as::<_, RunBudgetsRow>(
        "UPDATE workflow_runs \
         SET transitions_count = transitions_count + 1, \
             active_seconds = active_seconds + $1, \
             cost_usd = cost_usd + $2, updated_at = $3 \
         WHERE id = $4 \
         RETURNING limits_json, active_seconds, cost_usd",
    )
    .bind(metrics.active_seconds_delta)
    .bind(metrics.cost_delta_usd.as_micros())
    .bind(now)
    .bind(metrics.run_id.as_uuid())
    .fetch_one(&mut **tx)
    .await
    .map_err(map_sqlx_err)?;

    let limits: RunLimits =
        serde_json::from_value(row.limits_json).map_err(|e| StoreError::Decode {
            entity: "workflow_run",
            message: format!("invalid limits_json: {e}"),
            source: Some(Box::new(e)),
        })?;

    Ok(UpdatedRunBudgets {
        limits,
        active_seconds: u64::try_from(row.active_seconds).unwrap_or(0),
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

    sqlx::query(
        "INSERT INTO workflow_tasks ( \
            id, run_id, state_name, visit_index, status, idempotency_policy, \
            input_revision_id, input_json, lease_epoch, created_at, updated_at \
         ) VALUES ($1, $2, $3, $4, 'ready', $5, $6, $7, 0, $8, $8)",
    )
    .bind(next_task_id.as_uuid())
    .bind(run_id.as_uuid())
    .bind(next_state.as_str())
    .bind(existing_visits.saturating_add(1))
    .bind(policy.as_db_str())
    .bind(next_rev)
    .bind(input_json)
    .bind(now)
    .execute(&mut **tx)
    .await
    .map_err(map_sqlx_err)?;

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
    let timeout_secs = i64::try_from(timeout.as_secs()).unwrap_or(86_400);
    let expires_at = now + ChronoDuration::seconds(timeout_secs);

    sqlx::query(
        "INSERT INTO workflow_tasks ( \
            id, run_id, state_name, visit_index, status, idempotency_policy, \
            input_revision_id, input_json, lease_epoch, created_at, updated_at \
         ) VALUES ($1, $2, $3, 1, 'waiting_approval', 'safe_to_repeat', $4, $5, 0, $6, $6)",
    )
    .bind(gate_task_id.as_uuid())
    .bind(run_id.as_uuid())
    .bind(gate_state.as_str())
    .bind(prev_input_rev)
    .bind(serde_json::json!({ "approval_id": approval_id }))
    .bind(now)
    .execute(&mut **tx)
    .await
    .map_err(map_sqlx_err)?;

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

    let (status_str, detail_json) = encode_run_status(&RunStatus::WaitingApproval { approval_id });
    sqlx::query(
        "UPDATE workflow_runs \
         SET status = $1, status_detail_json = $2, updated_at = $3 \
         WHERE id = $4",
    )
    .bind(status_str)
    .bind(detail_json)
    .bind(now)
    .bind(run_id.as_uuid())
    .execute(&mut **tx)
    .await
    .map_err(map_sqlx_err)?;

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
    let (status_str, detail_json) = encode_run_status(status);
    sqlx::query(
        "UPDATE workflow_runs \
         SET status = $1, status_detail_json = $2, updated_at = $3 \
         WHERE id = $4",
    )
    .bind(status_str)
    .bind(detail_json)
    .bind(now)
    .bind(run_id.as_uuid())
    .execute(&mut **tx)
    .await
    .map_err(map_sqlx_err)?;

    push_event_tx(
        tx,
        run_id,
        Some(task_id),
        "RunCompleted",
        serde_json::json!({ "status": status_str }),
        now,
    )
    .await?;

    Ok(())
}
