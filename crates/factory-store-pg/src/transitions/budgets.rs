//! Run metrics accounting and post-step budget enforcement.

use chrono::{DateTime, Utc};
use factory_core::error::RunStoreError;
use factory_core::ids::{RunId, TaskId};
use factory_core::model::{CostUsd, RunLimits, RunStatus};
use factory_dsl::TaskErrorCode;
use sqlx::{Postgres, Transaction};

use super::finish_run_tx;
use crate::db::{decode_json, map_sqlx_err};
use crate::mapping::RunBudgetsRow;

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
    pub(super) limits: RunLimits,
    active_seconds: u64,
    cost_usd: CostUsd,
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
