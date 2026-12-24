//! Lock-free candidate ranking and single-transaction atomic backlog dispatch
//! enforcing per-repository `max_concurrent_runs` and live authorization.

use chrono::{DateTime, Utc};
use factory_core::error::StoreError;
use factory_core::events::ChangeEvent;
use factory_core::identity::{AuthContext, TenantRole};
use factory_core::ids::{CommitSha, IdempotencyKey, RepositoryId, WorkItemId};
use factory_core::intake::{
    DispatchCandidate, DispatchOutcome, WorkItem, WorkItemCreator, WorkSourceKind,
    validate_work_item_run_inputs,
};
use factory_core::model::{CreateRunRequest, RunCreator, RunTarget, RunWorkflowSource};
use sqlx::{FromRow, Postgres, Transaction};
use uuid::Uuid;

use crate::PgStore;
use crate::db::{map_sqlx_err, notify_change_tx};
use crate::intake::outbox::upsert_outbox_tx;
use crate::intake::work_item_rows::{WORK_ITEM_COLUMNS, WorkItemRow};
use crate::repositories::lock_repository_for_no_key_update_tx;

#[derive(FromRow)]
struct CandidateRow {
    id: Uuid,
    tenant_id: Uuid,
    repository_id: Uuid,
    target_ref: String,
    dispatch_error_count: i32,
}

impl PgStore {
    /// Selects up to `limit` queued items ranked per repository so a single
    /// high-volume repository cannot starve other repositories.
    pub(crate) async fn list_dispatch_candidates_impl(
        &self,
        now: DateTime<Utc>,
        limit: u32,
    ) -> Result<Vec<DispatchCandidate>, StoreError> {
        let limit = i64::from(limit.clamp(1, 200));
        let rows = sqlx::query_as::<_, CandidateRow>(
            "WITH repo_active AS ( \
                 SELECT tenant_id, repository_id, COUNT(*)::int AS active_cnt \
                 FROM workflow_runs \
                 WHERE repository_id IS NOT NULL \
                   AND status IN ('pending', 'running', 'waiting_approval') \
                 GROUP BY tenant_id, repository_id \
             ), ranked AS ( \
                 SELECT w.id, w.tenant_id, w.repository_id, w.target_ref, w.dispatch_error_count, \
                        w.priority, w.created_at, \
                        r.max_concurrent_runs - COALESCE(a.active_cnt, 0) AS available_slots, \
                        ROW_NUMBER() OVER ( \
                            PARTITION BY w.tenant_id, w.repository_id \
                            ORDER BY w.priority DESC, w.created_at ASC, w.id ASC \
                        ) AS repo_rank \
                 FROM work_items w \
                 JOIN repositories r ON r.tenant_id = w.tenant_id AND r.id = w.repository_id \
                 LEFT JOIN repo_active a \
                   ON a.tenant_id = w.tenant_id AND a.repository_id = w.repository_id \
                 WHERE w.status = 'queued' \
                   AND w.next_dispatch_at <= $1 \
                   AND r.archived_at IS NULL \
             ) \
             SELECT id, tenant_id, repository_id, target_ref, dispatch_error_count \
             FROM ranked \
             WHERE available_slots > 0 AND repo_rank <= available_slots \
             ORDER BY priority DESC, created_at ASC, id ASC \
             LIMIT $2",
        )
        .bind(now)
        .bind(limit)
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_err)?;

        rows.into_iter()
            .map(|r| {
                Ok(DispatchCandidate {
                    work_item_id: WorkItemId::from_uuid(r.id),
                    tenant_id: r.tenant_id,
                    repository_id: RepositoryId::from_uuid(r.repository_id),
                    target_ref: r.target_ref,
                    dispatch_error_count: u32::try_from(r.dispatch_error_count).map_err(|_| {
                        StoreError::Decode {
                            entity: "work_item",
                            message: format!(
                                "negative dispatch_error_count: {}",
                                r.dispatch_error_count
                            ),
                            source: None,
                        }
                    })?,
                })
            })
            .collect()
    }

    /// Canonical lock order: `repositories (FOR NO KEY UPDATE)` -> `work_items`
    /// -> insert new `workflow_runs` -> `intake_status_outbox`.
    #[allow(clippy::too_many_lines)]
    pub(crate) async fn dispatch_work_item_impl(
        &self,
        candidate: &DispatchCandidate,
        base_commit_sha: &CommitSha,
        now: DateTime<Utc>,
    ) -> Result<DispatchOutcome, StoreError> {
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;

        // 1. Lock repository FOR NO KEY UPDATE (does not block FK checks).
        let Some(repo) = lock_repository_for_no_key_update_tx(
            &mut tx,
            candidate.tenant_id,
            candidate.repository_id,
        )
        .await?
        else {
            tx.rollback().await.map_err(map_sqlx_err)?;
            return Ok(DispatchOutcome::Skipped);
        };

        // 2. Re-check active runs against `max_concurrent_runs`.
        let active_runs: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM workflow_runs \
             WHERE tenant_id = $1 AND repository_id = $2 \
               AND status IN ('pending', 'running', 'waiting_approval')",
        )
        .bind(candidate.tenant_id)
        .bind(candidate.repository_id.as_uuid())
        .fetch_one(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;
        if active_runs >= i64::from(repo.settings.max_concurrent_runs) {
            tx.rollback().await.map_err(map_sqlx_err)?;
            return Ok(DispatchOutcome::AtCapacity);
        }

        // 3. Lock the work item immediately BEFORE any mutation or authz failure
        //    write so a concurrent cancel is never overwritten.
        let maybe_item = sqlx::query_as::<_, WorkItemRow>(&format!(
            "SELECT {WORK_ITEM_COLUMNS} FROM work_items \
             WHERE tenant_id = $1 AND id = $2 AND status = 'queued' AND next_dispatch_at <= $3 \
             FOR UPDATE SKIP LOCKED"
        ))
        .bind(candidate.tenant_id)
        .bind(candidate.work_item_id.as_uuid())
        .bind(now)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;
        let Some(item_row) = maybe_item else {
            tx.rollback().await.map_err(map_sqlx_err)?;
            return Ok(DispatchOutcome::Skipped);
        };
        let item = item_row.into_domain()?;

        // 4. Re-verify live authorization from the locked item.
        let live_user_auth = match &item.creator {
            WorkItemCreator::User { user_id, login } => {
                match resolve_live_user_auth_tx(&mut tx, item.tenant_id, *user_id, login).await? {
                    Some(auth) if repo.settings.run_access.permits(&auth) => Some(auth),
                    _ => {
                        let reason = "sender is no longer authorized to run on this repository";
                        fail_locked_item_tx(
                            &mut tx,
                            item.tenant_id,
                            item.id,
                            item.source_kind,
                            item.external_issue_number,
                            reason,
                            now,
                        )
                        .await?;
                        tx.commit().await.map_err(map_sqlx_err)?;
                        return Ok(DispatchOutcome::FailedPermanent {
                            reason: reason.to_owned(),
                        });
                    }
                }
            }
            WorkItemCreator::System { .. } => {
                if let Some(reason) = inactive_automation_tx(&mut tx, &item).await? {
                    fail_locked_item_tx(
                        &mut tx,
                        item.tenant_id,
                        item.id,
                        item.source_kind,
                        item.external_issue_number,
                        reason,
                        now,
                    )
                    .await?;
                    tx.commit().await.map_err(map_sqlx_err)?;
                    return Ok(DispatchOutcome::FailedPermanent {
                        reason: reason.to_owned(),
                    });
                }
                None
            }
        };

        // 5. Build and validate CreateRunRequest from the locked item.
        let limits =
            match validate_work_item_run_inputs(&item.prompt, &item.verify_command, &item.limits) {
                Ok(limits) => limits,
                Err(err) => {
                    let reason = err.to_string();
                    fail_locked_item_tx(
                        &mut tx,
                        item.tenant_id,
                        item.id,
                        item.source_kind,
                        item.external_issue_number,
                        &reason,
                        now,
                    )
                    .await?;
                    tx.commit().await.map_err(map_sqlx_err)?;
                    return Ok(DispatchOutcome::FailedPermanent { reason });
                }
            };
        let workflow = match item.workflow_id {
            Some(workflow_id) => RunWorkflowSource::Saved {
                workflow_id,
                revision: None,
            },
            None => RunWorkflowSource::RepositoryDefault,
        };
        let req = CreateRunRequest {
            workflow,
            target: RunTarget::Repository(item.repository_id),
            base_commit_sha: base_commit_sha.clone(),
            prompt: item.prompt.clone(),
            verify_command: item.verify_command.clone(),
            limits,
            llm_provider_ids: Vec::new(),
            mcp_server_ids: Vec::new(),
        };
        let origin = item.to_run_origin();
        let scope = format!("dispatch_work_item:{}", item.tenant_id);
        let key = IdempotencyKey::parse(&format!(
            "work-item:{}:a{}",
            item.id, item.dispatch_attempts
        ))?;
        let creator = match (&live_user_auth, &item.creator) {
            (Some(auth), _) => RunCreator::User(auth),
            (
                None,
                WorkItemCreator::System {
                    label,
                    sod_blocked_user_id,
                },
            ) => RunCreator::System {
                tenant_id: item.tenant_id,
                actor_label: label,
                sod_blocked_user_id: *sod_blocked_user_id,
            },
            (None, WorkItemCreator::User { .. }) => {
                return Err(StoreError::InvalidTransition {
                    reason: "missing resolved user auth for user-created work item".to_owned(),
                });
            }
        };

        // 6. Create run in this transaction under the dedicated dispatch scope.
        let run = self
            .create_run_in_tx(&mut tx, creator, &scope, &key, &req, Some(origin), now)
            .await?;

        // 7. Transition work item to running and record run link.
        sqlx::query(
            "UPDATE work_items \
             SET status = 'running', run_id = $1, status_detail = NULL, \
                 dispatch_attempts = dispatch_attempts + 1, dispatch_error_count = 0, \
                 updated_at = $2 \
             WHERE tenant_id = $3 AND id = $4",
        )
        .bind(run.id.as_uuid())
        .bind(now)
        .bind(item.tenant_id)
        .bind(item.id.as_uuid())
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        if item.source_kind == WorkSourceKind::GithubIssue && item.external_issue_number.is_some() {
            upsert_outbox_tx(&mut tx, item.tenant_id, item.id).await?;
        }
        notify_change_tx(
            &mut tx,
            &ChangeEvent::WorkItem {
                tenant_id: item.tenant_id,
                work_item_id: item.id,
            },
        )
        .await?;

        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(DispatchOutcome::Dispatched(run.id))
    }

    pub(crate) async fn defer_dispatch_retry_impl(
        &self,
        tenant_id: Uuid,
        id: WorkItemId,
        next_dispatch_at: DateTime<Utc>,
        reason: &str,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        sqlx::query(
            "UPDATE work_items \
             SET dispatch_error_count = dispatch_error_count + 1, \
                 next_dispatch_at = $1, status_detail = $2, updated_at = $3 \
             WHERE tenant_id = $4 AND id = $5 AND status = 'queued'",
        )
        .bind(next_dispatch_at)
        .bind(reason)
        .bind(now)
        .bind(tenant_id)
        .bind(id.as_uuid())
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        Ok(())
    }

    pub(crate) async fn fail_dispatch_permanent_impl(
        &self,
        tenant_id: Uuid,
        id: WorkItemId,
        reason: &str,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;
        let row: Option<(String, Option<i64>)> = sqlx::query_as(
            "UPDATE work_items \
             SET status = 'failed', status_detail = $1, updated_at = $2 \
             WHERE tenant_id = $3 AND id = $4 AND status = 'queued' \
             RETURNING source_kind, external_issue_number",
        )
        .bind(reason)
        .bind(now)
        .bind(tenant_id)
        .bind(id.as_uuid())
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;
        if let Some((kind, issue_num)) = row {
            if kind == WorkSourceKind::GithubIssue.as_str() && issue_num.is_some() {
                upsert_outbox_tx(&mut tx, tenant_id, id).await?;
            }
            notify_change_tx(
                &mut tx,
                &ChangeEvent::WorkItem {
                    tenant_id,
                    work_item_id: id,
                },
            )
            .await?;
        }
        tx.commit().await.map_err(map_sqlx_err)
    }
}

/// Why the rule or schedule that created a system item no longer permits it
/// to run, if it does not.
async fn inactive_automation_tx(
    tx: &mut Transaction<'_, Postgres>,
    item: &WorkItem,
) -> Result<Option<&'static str>, StoreError> {
    let checks = [
        (
            item.rule_id.map(|id| id.as_uuid()),
            "SELECT EXISTS(SELECT 1 FROM intake_rules \
             WHERE tenant_id = $1 AND id = $2 AND enabled = true AND archived_at IS NULL)",
            "intake rule was disabled or archived before dispatch",
        ),
        (
            item.schedule_id.map(|id| id.as_uuid()),
            "SELECT EXISTS(SELECT 1 FROM schedules \
             WHERE tenant_id = $1 AND id = $2 AND enabled = true AND archived_at IS NULL)",
            "schedule was disabled or deleted before dispatch",
        ),
    ];
    for (id, query, reason) in checks {
        let Some(id) = id else {
            continue;
        };
        let active: bool = sqlx::query_scalar(query)
            .bind(item.tenant_id)
            .bind(id)
            .fetch_one(&mut **tx)
            .await
            .map_err(map_sqlx_err)?;
        if !active {
            return Ok(Some(reason));
        }
    }
    Ok(None)
}

async fn fail_locked_item_tx(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: Uuid,
    id: WorkItemId,
    source_kind: WorkSourceKind,
    external_issue_number: Option<u64>,
    reason: &str,
    now: DateTime<Utc>,
) -> Result<(), StoreError> {
    sqlx::query(
        "UPDATE work_items SET status = 'failed', status_detail = $1, updated_at = $2 \
         WHERE tenant_id = $3 AND id = $4",
    )
    .bind(reason)
    .bind(now)
    .bind(tenant_id)
    .bind(id.as_uuid())
    .execute(&mut **tx)
    .await
    .map_err(map_sqlx_err)?;
    if source_kind == WorkSourceKind::GithubIssue && external_issue_number.is_some() {
        upsert_outbox_tx(tx, tenant_id, id).await?;
    }
    notify_change_tx(
        tx,
        &ChangeEvent::WorkItem {
            tenant_id,
            work_item_id: id,
        },
    )
    .await
}

async fn resolve_live_user_auth_tx(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: Uuid,
    user_id: Uuid,
    fallback_login: &str,
) -> Result<Option<AuthContext>, StoreError> {
    // Reject disabled local accounts (`local_credentials.disabled_at IS NOT NULL`).
    let disabled: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM local_credentials WHERE user_id = $1 AND disabled_at IS NOT NULL)",
    )
    .bind(user_id)
    .fetch_one(&mut **tx)
    .await
    .map_err(map_sqlx_err)?;
    if disabled {
        return Ok(None);
    }

    let row: Option<(String, String)> = sqlx::query_as(
        "SELECT m.role, t.slug \
         FROM tenant_memberships m \
         JOIN tenants t ON t.id = m.tenant_id \
         WHERE m.tenant_id = $1 AND m.user_id = $2",
    )
    .bind(tenant_id)
    .bind(user_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(map_sqlx_err)?;

    let Some((role_str, tenant_slug)) = row else {
        return Ok(None);
    };
    let role = TenantRole::parse(&role_str).ok_or_else(|| StoreError::Decode {
        entity: "tenant_membership",
        message: format!("unknown role {role_str:?}"),
        source: None,
    })?;
    Ok(Some(AuthContext {
        user_id,
        tenant_id,
        tenant_slug,
        role,
        login: fallback_login.to_owned(),
    }))
}
