mod gate;

use chrono::{DateTime, Utc};

use factory_core::dsl_exec;
use factory_core::error::RunStoreError;
use factory_core::identity::AuthContext;
use factory_core::ids::{ApprovalId, IdempotencyKey, RepositoryId, RunId, StateName, TaskId};
use factory_core::model::{
    ApprovalDecision, ApprovalRequest, ApprovalStatus, IdempotencyPolicy, IdempotentOutcome,
    RunEventKind, RunStatus, TaskStatus,
};
use factory_core::ports::ApprovalDecisionAccess;
use factory_core::repository::RunAccess;
use factory_dsl::{StateDef, TaskErrorCode};
use gate::{GateEntryError, enter_next_gate_tx};
use uuid::Uuid;

use sqlx::{Postgres, Transaction};

use crate::PgStore;
use crate::db::{fingerprint_json, map_sqlx_err, push_event_tx, run_idempotent_tx};
use crate::identity_helpers::CAN_SIGN_IN;
use crate::mapping::{ApprovalRow, TaskStateInputRow};

/// Idempotency scope for an approval decision. Keyed by tenant and
/// reviewer user id as well as run so two users reusing the same client
/// key on one run do not collide (mirrors `create_run` scope). Both ids
/// are UUIDs, so neither can inject a ':' separator.
fn approval_idempotency_scope(auth: &AuthContext, run_id: RunId) -> String {
    format!("approval:{}:{}:{run_id}", auth.tenant_id, auth.user_id)
}

/// One reviewer's decision on one named approval gate.
struct DecisionRequest<'a> {
    auth: &'a AuthContext,
    run_id: RunId,
    approval_id: ApprovalId,
    decision: &'a ApprovalDecision,
    now: DateTime<Utc>,
}

impl PgStore {
    pub(crate) async fn decide_approval_idempotent_inner(
        &self,
        auth: &AuthContext,
        idempotency_key: &IdempotencyKey,
        run_id: RunId,
        approval_id: ApprovalId,
        decision: &ApprovalDecision,
        now: DateTime<Utc>,
    ) -> Result<IdempotentOutcome<ApprovalRequest>, RunStoreError> {
        let scope = approval_idempotency_scope(auth, run_id);
        let fingerprint = fingerprint_json(&serde_json::json!({
            "tenant_id": auth.tenant_id,
            "user_id": auth.user_id,
            "run_id": run_id,
            "approval_id": approval_id,
            "reviewer": auth.login,
            "decision": decision,
        }))?;
        let request = DecisionRequest {
            auth,
            run_id,
            approval_id,
            decision,
            now,
        };
        run_idempotent_tx(
            &self.pool,
            &scope,
            idempotency_key,
            &fingerprint,
            now,
            "approval",
            async |tx| {
                check_reviewer_may_decide_tx(tx, auth, run_id).await?;
                let approval = resolve_pending_approval_tx(tx, &request).await?;
                advance_past_gate_tx(tx, &request, &approval).await?;
                Ok(approval)
            },
        )
        .await
    }
}

/// Tenant, creator, separation-of-duties blocker, and repository of a run.
type RunDecisionRow = (
    uuid::Uuid,
    Option<uuid::Uuid>,
    Option<uuid::Uuid>,
    Option<uuid::Uuid>,
);

/// Tenant scoping, repository run access, and separation of duties for
/// deciding on `run_id`, as a query result instead of an error: the
/// decision transaction and [`crate::queries`]'s `approval_decision_access`
/// share this one rule so a page never offers a control the store refuses.
pub(crate) async fn decision_access_tx(
    tx: &mut Transaction<'_, Postgres>,
    auth: &AuthContext,
    run_id: RunId,
) -> Result<ApprovalDecisionAccess, RunStoreError> {
    // Cross-tenant runs are indistinguishable from missing runs.
    let run_row: Option<RunDecisionRow> = sqlx::query_as(
        "SELECT tenant_id, created_by_user_id, sod_blocked_user_id, repository_id \
         FROM workflow_runs WHERE id = $1",
    )
    .bind(run_id.as_uuid())
    .fetch_optional(&mut **tx)
    .await
    .map_err(map_sqlx_err)?;
    let Some((run_tenant, run_creator, sod_blocked, repository_id)) = run_row else {
        return Err(RunStoreError::RunNotFound(run_id));
    };
    if run_tenant != auth.tenant_id {
        return Err(RunStoreError::RunNotFound(run_id));
    }
    // A repository's `run_access` gates who may decide its runs' approval
    // gates, not only who may start runs. Runs started from a plain URL
    // have no repository and stay unrestricted.
    let access = match repository_id {
        Some(id) => {
            match run_access_for_repository_tx(tx, auth.tenant_id, RepositoryId::from_uuid(id))
                .await
            {
                Ok(access) => access,
                Err(RunStoreError::Forbidden { reason }) => {
                    return Ok(ApprovalDecisionAccess::MayNot { reason });
                }
                Err(err) => return Err(err),
            }
        }
        None => RunAccess::Members,
    };
    if !access.permits(auth) {
        return Ok(ApprovalDecisionAccess::MayNot {
            reason: "you may not decide approvals for runs against this repository".to_owned(),
        });
    }
    // Separation of duties: the run's creator (or the owner of the
    // schedule/rule that created a system run) may not decide its approval
    // gate when another member who could review instead exists. "Could
    // review" means `run_access` permits them and they can sign in:
    // otherwise an admin who started an admins-only run could never get it
    // reviewed, because regular members are refused above. Single-member
    // tenants (personal) are exempt — nobody else can review.
    if run_creator == Some(auth.user_id) || sod_blocked == Some(auth.user_id) {
        let (mode, listed) = match &access {
            RunAccess::Members => ("members", Vec::new()),
            RunAccess::Admins => ("admins", Vec::new()),
            RunAccess::Users(users) => ("users", users.iter().copied().collect()),
        };
        let other_reviewer: bool = sqlx::query_scalar(&format!(
            "SELECT EXISTS(SELECT 1 FROM tenant_memberships m \
             WHERE m.tenant_id = $1 AND m.user_id <> $2 AND {CAN_SIGN_IN} \
             AND (m.role IN ('owner', 'admin') OR $3 = 'members' \
                  OR ($3 = 'users' AND m.user_id = ANY($4))))",
        ))
        .bind(auth.tenant_id)
        .bind(auth.user_id)
        .bind(mode)
        .bind(&listed)
        .fetch_one(&mut **tx)
        .await
        .map_err(map_sqlx_err)?;
        if other_reviewer {
            return Ok(ApprovalDecisionAccess::MayNot {
                reason: "run creator cannot decide its own approval (separation of duties)"
                    .to_owned(),
            });
        }
    }
    Ok(ApprovalDecisionAccess::MayDecide)
}

/// The decision transaction's enforcement form of [`decision_access_tx`].
async fn check_reviewer_may_decide_tx(
    tx: &mut Transaction<'_, Postgres>,
    auth: &AuthContext,
    run_id: RunId,
) -> Result<(), RunStoreError> {
    match decision_access_tx(tx, auth, run_id).await? {
        ApprovalDecisionAccess::MayDecide => Ok(()),
        ApprovalDecisionAccess::MayNot { reason } => Err(RunStoreError::Forbidden { reason }),
    }
}

/// The `run_access` of a run's repository, in the decision transaction.
/// A missing row fails closed: archived repositories keep their row, so a
/// run with a repository id should always find it.
pub(crate) async fn run_access_for_repository_tx(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: uuid::Uuid,
    repository_id: RepositoryId,
) -> Result<RunAccess, RunStoreError> {
    let row: Option<(String, Vec<uuid::Uuid>)> = sqlx::query_as(
        "SELECT r.run_access, ARRAY(SELECT u.user_id FROM repository_run_users u \
         WHERE u.tenant_id = r.tenant_id AND u.repository_id = r.id) \
         FROM repositories r WHERE r.tenant_id = $1 AND r.id = $2",
    )
    .bind(tenant_id)
    .bind(repository_id.as_uuid())
    .fetch_optional(&mut **tx)
    .await
    .map_err(map_sqlx_err)?;
    let Some((mode, users)) = row else {
        return Err(RunStoreError::Forbidden {
            reason: "the run's repository no longer exists".to_owned(),
        });
    };
    match mode.as_str() {
        "members" => Ok(RunAccess::Members),
        "admins" => Ok(RunAccess::Admins),
        "users" => Ok(RunAccess::Users(users.into_iter().collect())),
        other => Err(RunStoreError::Decode {
            entity: "repository",
            message: format!("unknown run_access {other:?}"),
            source: None,
        }),
    }
}

/// Records the decision on the named approval, which must still be pending
/// and unexpired.
async fn resolve_pending_approval_tx(
    tx: &mut Transaction<'_, Postgres>,
    request: &DecisionRequest<'_>,
) -> Result<ApprovalRequest, RunStoreError> {
    let &DecisionRequest {
        auth,
        run_id,
        approval_id,
        decision,
        now,
    } = request;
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
        return Err(RunStoreError::InvalidTransition {
            reason: format!(
                "approval {approval_id} is not pending for run {run_id}; \
                 review the run's current plan"
            ),
        });
    };

    let mut approval = approval_row.into_domain()?;
    if approval.expires_at <= now {
        return Err(RunStoreError::InvalidTransition {
            reason: format!("approval {} has expired", approval.id),
        });
    }

    let (new_status, feedback_opt) = match decision {
        ApprovalDecision::Approve { comment } => (ApprovalStatus::Approved, comment.clone()),
        ApprovalDecision::Reject { feedback } => (ApprovalStatus::Rejected, Some(feedback.clone())),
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
    Ok(approval)
}

/// Inserts the `Ready` task for a non-gate decision target and
/// returns the run to `running`.
#[allow(clippy::too_many_arguments)]
async fn schedule_ready_next_tx(
    tx: &mut Transaction<'_, Postgres>,
    run_id: RunId,
    next_state: &StateName,
    policy: IdempotencyPolicy,
    input_revision_id: Option<Uuid>,
    input_json: serde_json::Value,
    now: DateTime<Utc>,
) -> Result<(), RunStoreError> {
    crate::transitions::insert_state_task_tx(
        tx,
        TaskId::new(),
        run_id,
        next_state,
        TaskStatus::Ready,
        policy,
        input_revision_id,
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
    Ok(())
}

/// The decision event's payload: who decided and why (#471). The
/// rejection feedback (or approval comment) is bounded here as it is on
/// the approval row, so the event cannot grow unbounded.
fn decision_event_payload(
    approval: &ApprovalRequest,
    reviewer: &str,
    approved: bool,
) -> serde_json::Value {
    let mut payload = serde_json::json!({
        "approval_id": approval.id,
        "reviewer": reviewer,
    });
    if let Some(feedback) = &approval.feedback
        && let Some(object) = payload.as_object_mut()
    {
        let key = if approved {
            "approval_comment"
        } else {
            "approval_feedback"
        };
        object.insert(
            key.to_owned(),
            serde_json::Value::String(
                factory_core::text::truncate_bytes(feedback, 4096).to_owned(),
            ),
        );
    }
    payload
}

/// Completes the gate task, schedules the step the decision leads to, and
/// returns the run to `running`.
async fn advance_past_gate_tx(
    tx: &mut Transaction<'_, Postgres>,
    request: &DecisionRequest<'_>,
    approval: &ApprovalRequest,
) -> Result<(), RunStoreError> {
    let &DecisionRequest {
        auth,
        run_id,
        decision,
        now,
        ..
    } = request;
    let gate = sqlx::query_as::<_, TaskStateInputRow>(
        "UPDATE workflow_tasks SET status = 'succeeded', updated_at = $1 \
         WHERE id = $2 RETURNING run_id, state_name, input_revision_id",
    )
    .bind(now)
    .bind(approval.task_id.as_uuid())
    .fetch_one(&mut **tx)
    .await
    .map_err(map_sqlx_err)?;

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
            RunEventKind::ApprovalGranted,
        ),
        ApprovalDecision::Reject { feedback } => (
            false,
            serde_json::json!({
                "approval_feedback": feedback,
                "rejected_approval_id": approval.id,
            }),
            RunEventKind::ApprovalRejected,
        ),
    };
    let (next_state_name, next_policy) =
        dsl_exec::approval_decision_target(&workflow, &gate.state_name, approved)?;

    // Gate-to-gate (#334.7): enter the next gate's waiting state
    // directly instead of inserting a `Ready` task that a worker
    // would complete into a second `WaitingApproval` task. The
    // ready-task detour created two tasks per gate visit and raised
    // `visit_index` by 2, halving the repair-loop budget.
    // A next gate whose plan artifact was never produced (#472) must
    // not roll the decision back into a 409 loop: commit the decision
    // and fail the run with the reason, as the worker-driven path does.
    let mut gate_failure: Option<String> = None;
    if let Some(StateDef::WaitForApproval(wait)) = workflow.states.get(next_state_name.as_str()) {
        match enter_next_gate_tx(
            tx,
            run_id,
            &next_state_name,
            gate.input_revision_id,
            wait,
            now,
        )
        .await
        {
            Ok(()) => {}
            Err(GateEntryError::MissingArtifact { artifact }) => {
                gate_failure = Some(format!(
                    "wait_for_approval artifact `{artifact}` was not produced"
                ));
            }
            Err(GateEntryError::Store(err)) => return Err(err),
        }
    } else {
        schedule_ready_next_tx(
            tx,
            run_id,
            &next_state_name,
            next_policy,
            gate.input_revision_id,
            input_json,
            now,
        )
        .await?;
    }

    let payload = decision_event_payload(approval, &auth.login, approved);
    push_event_tx(tx, run_id, Some(approval.task_id), event_type, payload, now).await?;

    if let Some(reason) = gate_failure {
        crate::transitions::finish_run_tx(
            tx,
            run_id,
            approval.task_id,
            &RunStatus::Failed {
                error_code: TaskErrorCode::InvalidTransition.name().to_owned(),
                message: reason,
            },
            now,
        )
        .await?;
    }
    Ok(())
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
