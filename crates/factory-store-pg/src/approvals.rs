use chrono::{DateTime, Utc};
use factory_core::dsl_exec;
use factory_core::error::StoreError;
use factory_core::identity::AuthContext;
use factory_core::ids::{ApprovalId, IdempotencyKey, RunId, TaskId};
use factory_core::model::{
    ApprovalDecision, ApprovalRequest, ApprovalStatus, IdempotentOutcome, TaskStatus,
};

use crate::PgStore;
use crate::db::{
    fingerprint_json, insert_workflow_task_tx, map_sqlx_err, push_event_tx, run_idempotent_tx,
};
use crate::mapping::{ApprovalRow, TaskStateInputRow};

/// Idempotency scope for an approval decision. Keyed by tenant and
/// reviewer user id as well as run so two users reusing the same client
/// key on one run do not collide (mirrors `create_run` scope). Both ids
/// are UUIDs, so neither can inject a ':' separator.
fn approval_idempotency_scope(auth: &AuthContext, run_id: RunId) -> String {
    format!("approval:{}:{}:{run_id}", auth.tenant_id, auth.user_id)
}

impl PgStore {
    // Cohesive single-transaction idempotency + approval decision; splitting it would fragment the atomic SQL flow.
    #[allow(clippy::too_many_lines)]
    pub(crate) async fn decide_approval_idempotent_impl(
        &self,
        auth: &AuthContext,
        idempotency_key: &IdempotencyKey,
        run_id: RunId,
        approval_id: ApprovalId,
        decision: &ApprovalDecision,
        now: DateTime<Utc>,
    ) -> Result<IdempotentOutcome<ApprovalRequest>, StoreError> {
        let scope = approval_idempotency_scope(auth, run_id);
        let fingerprint = fingerprint_json(&serde_json::json!({
            "tenant_id": auth.tenant_id,
            "user_id": auth.user_id,
            "run_id": run_id,
            "approval_id": approval_id,
            "reviewer": auth.login,
            "decision": decision,
        }))?;
        let outcome = run_idempotent_tx(
            &self.pool,
            &scope,
            idempotency_key,
            &fingerprint,
            now,
            "approval",
            async |tx| {

        // Cross-tenant runs are indistinguishable from missing runs.
        let run_row: Option<(uuid::Uuid, Option<uuid::Uuid>, Option<uuid::Uuid>)> =
            sqlx::query_as(
                "SELECT tenant_id, created_by_user_id, sod_blocked_user_id \
                 FROM workflow_runs WHERE id = $1",
            )
            .bind(run_id.as_uuid())
            .fetch_optional(&mut **tx)
            .await
            .map_err(map_sqlx_err)?;
        let Some((run_tenant, run_creator, sod_blocked)) = run_row else {
            return Err(StoreError::RunNotFound(run_id));
        };
        if run_tenant != auth.tenant_id {
            return Err(StoreError::RunNotFound(run_id));
        }
        // Separation of duties (phase 3): the run's creator (or the owner of
        // the schedule/rule that created a system run) may not decide its
        // approval gate when another tenant member could review instead.
        // Single-member tenants (personal) are exempt — nobody else can review.
        if run_creator == Some(auth.user_id) || sod_blocked == Some(auth.user_id) {
            let other_member: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM tenant_memberships WHERE tenant_id = $1 AND user_id <> $2)").bind(auth.tenant_id).bind(auth.user_id).fetch_one(&mut **tx).await.map_err(map_sqlx_err)?;
            if other_member {
                return Err(StoreError::Forbidden {
                    reason: "run creator cannot decide its own approval (separation of duties)"
                        .to_owned(),
                });
            }
        }

        // Decide only the approval the reviewer named: another reviewer may
        // have rejected it since, leaving a newer plan pending.
        let approval_row = sqlx::query_as::<_, ApprovalRow>(
            "SELECT * FROM approval_requests \
             WHERE id = $1 AND run_id = $2 AND status = 'pending' \
             FOR UPDATE",
        )
        .bind(approval_id.as_uuid())
        .bind(run_id.as_uuid())
        .fetch_optional(&mut **tx)
        .await
        .map_err(map_sqlx_err)?;

        let Some(approval_row) = approval_row else {
            return Err(StoreError::InvalidTransition {
                reason: format!(
                    "approval {approval_id} is not pending for run {run_id}; \
                     review the run's current plan"
                ),
            });
        };

        let mut approval = approval_row.into_domain()?;
        if approval.expires_at <= now {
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
             SET status = $1, reviewer = $2, reviewer_user_id = $3, feedback = $4, resolved_at = $5 \
             WHERE id = $6",
        )
        .bind(new_status.as_db_str())
        .bind(&auth.login)
        .bind(auth.user_id)
        .bind(&feedback_opt)
        .bind(now)
        .bind(approval.id.as_uuid())
        .execute(&mut **tx)
        .await
        .map_err(map_sqlx_err)?;

        approval.status = new_status;
        approval.reviewer = Some(auth.login.clone());
        approval.feedback = feedback_opt;
        approval.resolved_at = Some(now);

        let gate_rev = sqlx::query_as::<_, TaskStateInputRow>(
            "UPDATE workflow_tasks SET status = 'succeeded', updated_at = $1 \
             WHERE id = $2 RETURNING run_id, state_name, input_revision_id",
        )
        .bind(now)
        .bind(approval.task_id.as_uuid())
        .fetch_one(&mut **tx)
        .await
        .map_err(map_sqlx_err)?;
        let gate_state_name = gate_rev.state_name;
        let input_rev_id = gate_rev.input_revision_id;

        let workflow_yaml: String =
            sqlx::query_scalar("SELECT workflow_yaml FROM workflow_runs WHERE id = $1")
                .bind(run_id.as_uuid())
                .fetch_one(&mut **tx)
                .await
                .map_err(map_sqlx_err)?;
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

        let cnt: i32 = sqlx::query_scalar(
            "SELECT COUNT(*)::int AS cnt FROM workflow_tasks \
             WHERE run_id = $1 AND state_name = $2",
        )
        .bind(run_id.as_uuid())
        .bind(next_state_name.as_str())
        .fetch_one(&mut **tx)
        .await
        .map_err(map_sqlx_err)?;

        let next_task_id = TaskId::new();
        insert_workflow_task_tx(
            tx,
            next_task_id,
            run_id,
            &next_state_name,
            cnt.saturating_add(1),
            TaskStatus::Ready,
            next_policy,
            input_rev_id,
            input_json,
            now,
        )
        .await?;

        sqlx::query(
            "UPDATE workflow_runs \
             SET status = 'running', status_detail_json = '{}'::jsonb, \
                 transitions_count = transitions_count + 1, updated_at = $1 \
             WHERE id = $2",
        )
        .bind(now)
        .bind(run_id.as_uuid())
        .execute(&mut **tx)
        .await
        .map_err(map_sqlx_err)?;

        push_event_tx(
            tx,
            run_id,
            Some(approval.task_id),
            event_type,
            serde_json::json!({
                "approval_id": approval.id,
                "reviewer": auth.login,
            }),
            now,
        )
        .await?;

        Ok(approval)
            },
        )
        .await?;
        Ok(outcome)
    }
}

#[cfg(test)]
mod tests {
    use super::approval_idempotency_scope;
    use factory_core::identity::AuthContext;
    use factory_core::ids::RunId;

    fn auth(user_id: uuid::Uuid) -> AuthContext {
        AuthContext {
            user_id,
            tenant_id: uuid::Uuid::from_u128(9),
            tenant_slug: "github-user-9".to_owned(),
            role: factory_core::identity::TenantRole::Member,
            login: "alice".to_owned(),
        }
    }

    #[test]
    fn approval_scope_is_namespaced_per_reviewer() {
        let run_id = RunId::new();
        let alice = auth(uuid::Uuid::from_u128(1));
        let bob = auth(uuid::Uuid::from_u128(2));
        assert_ne!(
            approval_idempotency_scope(&alice, run_id),
            approval_idempotency_scope(&bob, run_id)
        );
        assert_eq!(
            approval_idempotency_scope(&alice, run_id),
            format!("approval:{}:{}:{run_id}", alice.tenant_id, alice.user_id)
        );
    }
}
