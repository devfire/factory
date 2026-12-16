use chrono::{DateTime, Utc};
use factory_core::dsl_exec;
use factory_core::error::StoreError;
use factory_core::ids::{IdempotencyKey, RunId, TaskId};
use factory_core::model::{ApprovalDecision, ApprovalRequest, ApprovalStatus};
use sqlx::Row;
use uuid::Uuid;

use crate::PgStore;
use crate::db::{
    IdempotencyClaim, claim_idempotency_tx, complete_idempotency_tx, fingerprint_json,
    map_sqlx_err, push_event_tx,
};
use crate::mapping::row_to_approval;

impl PgStore {
    pub(crate) async fn decide_approval_idempotent_impl(
        &self,
        idempotency_key: &IdempotencyKey,
        run_id: RunId,
        reviewer: &str,
        decision: &ApprovalDecision,
        now: DateTime<Utc>,
    ) -> Result<ApprovalRequest, StoreError> {
        let scope = format!("approval:{run_id}");
        let fingerprint = fingerprint_json(&serde_json::json!({
            "run_id": run_id,
            "reviewer": reviewer,
            "decision": decision,
        }))?;
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;

        match claim_idempotency_tx::<ApprovalRequest>(
            &mut tx,
            &scope,
            idempotency_key,
            &fingerprint,
            now,
            "approval",
        )
        .await?
        {
            IdempotencyClaim::Replay(approval) => {
                tx.rollback().await.map_err(map_sqlx_err)?;
                return Ok(approval);
            }
            IdempotencyClaim::Claimed => {}
        }

        let approval_row = sqlx::query(
            "SELECT * FROM approval_requests \
             WHERE run_id = $1 AND status = 'pending' \
             ORDER BY created_at DESC LIMIT 1 \
             FOR UPDATE",
        )
        .bind(run_id.as_uuid())
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        let Some(approval_row) = approval_row else {
            tx.rollback().await.map_err(map_sqlx_err)?;
            return Err(StoreError::InvalidTransition {
                reason: format!("no pending approval for run {run_id}"),
            });
        };

        let mut approval = row_to_approval(&approval_row)?;
        if approval.expires_at <= now {
            tx.rollback().await.map_err(map_sqlx_err)?;
            return Err(StoreError::InvalidTransition {
                reason: format!("approval {} has expired", approval.id),
            });
        }

        let (new_status, feedback_opt) = match decision {
            ApprovalDecision::Approve { comment } => (ApprovalStatus::Approved, comment.clone()),
            ApprovalDecision::Reject { feedback } => {
                (ApprovalStatus::Rejected, Some(feedback.clone()))
            }
        };

        sqlx::query(
            "UPDATE approval_requests \
             SET status = $1, reviewer = $2, feedback = $3, resolved_at = $4 \
             WHERE id = $5",
        )
        .bind(new_status.as_db_str())
        .bind(reviewer)
        .bind(&feedback_opt)
        .bind(now)
        .bind(approval.id.as_uuid())
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        approval.status = new_status;
        approval.reviewer = Some(reviewer.to_owned());
        approval.feedback = feedback_opt;
        approval.resolved_at = Some(now);

        let gate_rev_row = sqlx::query(
            "UPDATE workflow_tasks SET status = 'succeeded', updated_at = $1 \
             WHERE id = $2 RETURNING state_name, input_revision_id",
        )
        .bind(now)
        .bind(approval.task_id.as_uuid())
        .fetch_one(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;
        let gate_state_name: String =
            gate_rev_row.try_get("state_name").map_err(map_sqlx_err)?;
        let input_rev_id: Option<Uuid> =
            gate_rev_row.try_get("input_revision_id").map_err(map_sqlx_err)?;

        let run_yaml_row = sqlx::query("SELECT workflow_yaml FROM workflow_runs WHERE id = $1")
            .bind(run_id.as_uuid())
            .fetch_one(&mut *tx)
            .await
            .map_err(map_sqlx_err)?;
        let workflow_yaml: String = run_yaml_row.try_get("workflow_yaml").map_err(map_sqlx_err)?;
        let (workflow, _) = dsl_exec::parse_workflow(&workflow_yaml)?;

        let (approved, input_json, event_type) = match decision {
            ApprovalDecision::Approve { .. } => (
                true,
                serde_json::json!({
                    "approval_id": approval.id,
                    "binding": approval.binding,
                }),
                "ApprovalGranted",
            ),
            ApprovalDecision::Reject { feedback } => (
                false,
                serde_json::json!({
                    "approval_feedback": feedback,
                    "rejected_approval_id": approval.id,
                }),
                "ApprovalRejected",
            ),
        };
        let (next_state_name, next_policy) =
            dsl_exec::approval_decision_target(&workflow, &gate_state_name, approved)?;

        let count_row = sqlx::query(
            "SELECT COUNT(*)::int AS cnt FROM workflow_tasks \
             WHERE run_id = $1 AND state_name = $2",
        )
        .bind(run_id.as_uuid())
        .bind(next_state_name.as_str())
        .fetch_one(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;
        let cnt: i32 = count_row.try_get("cnt").map_err(map_sqlx_err)?;

        let next_task_id = TaskId::new();
        sqlx::query(
            "INSERT INTO workflow_tasks ( \
                id, run_id, state_name, visit_index, status, idempotency_policy, \
                input_revision_id, input_json, lease_epoch, created_at, updated_at \
             ) VALUES ($1, $2, $3, $4, 'ready', $5, $6, $7, 0, $8, $8)",
        )
        .bind(next_task_id.as_uuid())
        .bind(run_id.as_uuid())
        .bind(next_state_name.as_str())
        .bind(cnt.saturating_add(1))
        .bind(next_policy.as_db_str())
        .bind(input_rev_id)
        .bind(input_json)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        sqlx::query(
            "UPDATE workflow_runs \
             SET status = 'running', status_detail_json = '{}'::jsonb, \
                 transitions_count = transitions_count + 1, updated_at = $1 \
             WHERE id = $2",
        )
        .bind(now)
        .bind(run_id.as_uuid())
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        push_event_tx(
            &mut tx,
            run_id,
            Some(approval.task_id),
            event_type,
            serde_json::json!({
                "approval_id": approval.id,
                "reviewer": reviewer,
            }),
            now,
        )
        .await?;

        complete_idempotency_tx(&mut tx, &scope, idempotency_key, &approval, "approval").await?;

        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(approval)
    }
}
