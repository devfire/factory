use std::collections::BTreeMap;
use std::time::Duration;

use chrono::{DateTime, Utc};
use factory_core::dsl_exec;
use factory_core::error::StoreError;
use factory_core::identity::AuthContext;
use factory_core::ids::{CommitSha, IdempotencyKey, RevisionId, RunId, Sha256Hex, TaskId};
use factory_core::intake::RunWorkOrigin;
use factory_core::model::{
    CostUsd, CreateRunRequest, IdempotentOutcome, RunCreator, RunLimits, RunStatus, RunTarget,
    RunWorkflowSource, TaskStatus, WorkflowRun,
};
use factory_core::repository::WorkflowPolicy;
use serde::Serialize;
use sqlx::{Postgres, Transaction};

use crate::PgStore;
use crate::db::{
    IdempotencyClaim, checked_deadline, claim_idempotency_tx, complete_idempotency_tx,
    fingerprint_json, insert_workflow_task_tx, map_sqlx_err, push_event_tx, run_idempotent_tx,
};
use crate::llm_providers::parse_llm_kind;
use crate::repositories::lock_repository_tx;
use crate::workflow_rows::resolve_saved_workflow_tx;

/// The request body as hashed into the idempotency fingerprint.
#[derive(Serialize)]
struct FingerprintBody<'a> {
    workflow: &'a RunWorkflowSource,
    target: &'a RunTarget,
    base_commit_sha: &'a CommitSha,
    prompt: &'a str,
    verify_command: &'a [String],
    limits: &'a RunLimits,
}

/// Fingerprints every field of `req`, attachment ids included: reusing a key
/// with different providers/servers must be a 409 conflict, not a silent replay.
fn run_fingerprint(req: &CreateRunRequest) -> Result<Sha256Hex, StoreError> {
    let CreateRunRequest {
        workflow,
        target,
        base_commit_sha,
        prompt,
        verify_command,
        limits,
        llm_provider_ids,
        mcp_server_ids,
    } = req;
    let body = FingerprintBody {
        workflow,
        target,
        base_commit_sha,
        prompt,
        verify_command,
        limits,
    };
    fingerprint_json(&(body, llm_provider_ids, mcp_server_ids))
}

impl PgStore {
    pub(crate) async fn create_run_idempotent_impl(
        &self,
        auth: &AuthContext,
        idempotency_key: &IdempotencyKey,
        req: &CreateRunRequest,
        now: DateTime<Utc>,
    ) -> Result<IdempotentOutcome<WorkflowRun>, StoreError> {
        let scope = format!("create_run:{}:{}", auth.tenant_id, auth.user_id);
        let fingerprint = run_fingerprint(req)?;
        run_idempotent_tx(
            &self.pool,
            &scope,
            idempotency_key,
            &fingerprint,
            now,
            "run",
            async |tx| {
                self.insert_run_in_tx(tx, RunCreator::User(auth), req, None, now)
                    .await
            },
        )
        .await
    }

    /// Creates a run idempotently inside an already-open caller transaction
    /// (used by backlog dispatch with scope `dispatch_work_item:{tenant_id}`).
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn create_run_in_tx(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        creator: RunCreator<'_>,
        scope: &str,
        idempotency_key: &IdempotencyKey,
        req: &CreateRunRequest,
        origin: Option<RunWorkOrigin>,
        now: DateTime<Utc>,
    ) -> Result<WorkflowRun, StoreError> {
        let fingerprint = run_fingerprint(req)?;
        match claim_idempotency_tx::<WorkflowRun>(
            tx,
            scope,
            idempotency_key,
            &fingerprint,
            now,
            "run",
        )
        .await?
        {
            IdempotencyClaim::Replay(cached) => Ok(cached),
            IdempotencyClaim::Claimed => {
                let run = self
                    .insert_run_in_tx(tx, creator, req, origin, now)
                    .await?;
                complete_idempotency_tx(tx, scope, idempotency_key, &run, "run").await?;
                Ok(run)
            }
        }
    }

    // Cohesive single-transaction run insertion; splitting it would fragment the atomic SQL flow.
    #[allow(clippy::too_many_lines)]
    async fn insert_run_in_tx(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        creator: RunCreator<'_>,
        req: &CreateRunRequest,
        origin: Option<RunWorkOrigin>,
        now: DateTime<Utc>,
    ) -> Result<WorkflowRun, StoreError> {
        let tenant_id = creator.tenant_id();
        let llm_provider_ids = req.llm_provider_ids.as_slice();
        let mcp_server_ids = req.mcp_server_ids.as_slice();

        // Validate inside the transaction, after the idempotency replay
        // lookup: a provider deleted/disabled after the original creation
        // must not break replays, and `FOR SHARE` prevents a concurrent
        // deletion from surfacing as a raw FK 23503 on insert below.
        let mut validated_llm = self
            .validate_conn_ids_tx(tx, tenant_id, llm_provider_ids)
            .await?;

        // Permissions, policy and budgets of a registered repository are
        // enforced in the same transaction that creates the run.
        let repository = match &req.target {
            RunTarget::Url(_) => None,
            RunTarget::Repository(id) => Some(lock_repository_tx(tx, tenant_id, *id).await?),
        };
        let (repo_url, environment, limits) = match (&req.target, &repository) {
            (RunTarget::Url(url), _) => (url.clone(), BTreeMap::new(), req.limits.clone()),
            (RunTarget::Repository(id), found) => {
                let Some(found) = found else {
                    return Err(StoreError::RepositoryNotFound(*id));
                };
                let settings = &found.settings;
                // Interactive user runs enforce `run_access`; system runs
                // (schedules, security alerts, external sources) are already
                // admin-authorized via their enabled rule/schedule.
                if let Some(auth) = creator.user_auth()
                    && !settings.run_access.permits(auth)
                {
                    return Err(StoreError::Forbidden {
                        reason: "you may not start runs against this repository".to_owned(),
                    });
                }
                if settings.workflow_policy == WorkflowPolicy::SavedOnly
                    && matches!(req.workflow, RunWorkflowSource::Inline { .. })
                {
                    return Err(StoreError::Forbidden {
                        reason: "this repository only runs saved workflows".to_owned(),
                    });
                }
                (
                    found.clone_url.clone(),
                    settings.environment.clone(),
                    settings.limits.clamp(&req.limits)?,
                )
            }
        };
        let default_workflow;
        let workflow_source = match &req.workflow {
            RunWorkflowSource::RepositoryDefault => {
                let workflow_id = repository
                    .as_ref()
                    .and_then(|r| r.settings.default_workflow_id)
                    .ok_or_else(|| StoreError::InvalidRepositoryRequest {
                        reason: "no workflow given and the repository has no default workflow"
                            .to_owned(),
                    })?;
                default_workflow = RunWorkflowSource::Saved {
                    workflow_id,
                    revision: None,
                };
                &default_workflow
            }
            explicit @ (RunWorkflowSource::Inline { .. } | RunWorkflowSource::Saved { .. }) => {
                explicit
            }
        };
        let (workflow_id, workflow_revision, workflow_name, workflow_yaml) = match workflow_source {
            RunWorkflowSource::Inline {
                workflow_name,
                workflow_yaml,
            } => (None, None, workflow_name.clone(), workflow_yaml.clone()),
            RunWorkflowSource::Saved {
                workflow_id,
                revision,
            } => {
                let resolved =
                    resolve_saved_workflow_tx(tx, tenant_id, *workflow_id, *revision).await?;
                (
                    Some(resolved.workflow_id),
                    Some(resolved.revision),
                    resolved.workflow_name,
                    resolved.workflow_yaml,
                )
            }
            // Replaced by a saved workflow above.
            RunWorkflowSource::RepositoryDefault => {
                return Err(StoreError::InvalidRepositoryRequest {
                    reason: "the repository default workflow was not resolved".to_owned(),
                });
            }
        };
        let workflow_revision_i32 = workflow_revision
            .map(|rev| {
                i32::try_from(rev).map_err(|_| StoreError::InvalidTransition {
                    reason: format!("workflow revision {rev} out of range"),
                })
            })
            .transpose()?;

        // Snapshot a saved workflow's current LLM bindings onto the run
        // (in this transaction) so a later admin rebind cannot change
        // which connection an in-flight run bills. Inline runs already
        // snapshot the submitter's explicit `llm_provider_ids`.
        if let Some(saved_workflow_id) = workflow_id {
            let bound = sqlx::query_as::<_, (uuid::Uuid, String)>(
                "SELECT llm_provider_id, kind FROM workflow_llm_providers \
                 WHERE tenant_id = $1 AND workflow_id = $2 ORDER BY created_at, llm_provider_id",
            )
            .bind(tenant_id)
            .bind(saved_workflow_id.as_uuid())
            .fetch_all(&mut **tx)
            .await
            .map_err(map_sqlx_err)?;
            for (llm_provider_id, kind) in bound {
                validated_llm.push((
                    llm_provider_id,
                    parse_llm_kind("workflow_llm_providers", &kind)?,
                ));
            }
        }

        let (workflow, workflow_sha256) = dsl_exec::parse_workflow(&workflow_yaml)?;
        let (initial_state, initial_policy) = dsl_exec::initial_state_for(&workflow)?;
        // Resolve tenant skills inside the creation transaction so the
        // snapshot below captures exactly what the workflow referenced
        // (or every tenant skill when a task omits `skills`).
        let skill_entries = self
            .resolve_run_snapshot_entries_tx(tx, tenant_id, &workflow)
            .await?;

        let run_id = RunId::new();
        let wall_clock_deadline_at = checked_deadline(
            now,
            Duration::from_secs(limits.max_wall_clock_seconds()),
            "wall clock",
        )?;
        let limits_json = serde_json::to_value(&limits).map_err(|e| StoreError::Backend {
            message: format!("limits serialize failed: {e}"),
            source: Some(Box::new(e)),
        })?;
        let verify_json =
            serde_json::to_value(&req.verify_command).map_err(|e| StoreError::Backend {
                message: format!("verify_command serialize failed: {e}"),
                source: Some(Box::new(e)),
            })?;
        let source_issue_json = origin
            .as_ref()
            .map(|o| {
                serde_json::to_value(o).map_err(|e| StoreError::Backend {
                    message: format!("source_issue serialize failed: {e}"),
                    source: Some(Box::new(e)),
                })
            })
            .transpose()?;
        let work_item_id = origin.as_ref().map(|o| o.work_item_id);

        sqlx::query(
            "INSERT INTO workflow_runs ( \
                tenant_id, created_by_user_id, sod_blocked_user_id, \
                id, workflow_id, workflow_revision, workflow_name, workflow_yaml, workflow_sha256, \
                repo_url, base_commit_sha, prompt, verify_command_json, status, status_detail_json, \
                limits_json, transitions_count, active_seconds, cost_usd, created_at, updated_at, \
                wall_clock_deadline_at, llm_providers_snapshotted, \
                repository_id, environment_json, requested_by, work_item_id, source_issue_json \
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, 'pending', '{}'::jsonb, $14, 0, 0, 0, $15, $15, $16, true, $17, $18, $19, $20, $21)",
        )
        .bind(tenant_id)
        .bind(creator.created_by_user_id())
        .bind(creator.sod_blocked_user_id())
        .bind(run_id.as_uuid())
        .bind(workflow_id.map(|id| id.as_uuid()))
        .bind(workflow_revision_i32)
        .bind(&workflow_name)
        .bind(&workflow_yaml)
        .bind(workflow_sha256.as_str())
        .bind(&repo_url)
        .bind(req.base_commit_sha.as_str())
        .bind(&req.prompt)
        .bind(verify_json)
        .bind(limits_json)
        .bind(now)
        .bind(wall_clock_deadline_at)
        .bind(repository.as_ref().map(|r| r.id.as_uuid()))
        .bind(sqlx::types::Json(&environment))
        .bind(creator.actor_label())
        .bind(work_item_id.map(|w| w.as_uuid()))
        .bind(source_issue_json)
        .execute(&mut **tx)
        .await
        .map_err(map_sqlx_err)?;

        self.resolve_and_snapshot_run_mcp_servers_tx(
            tx,
            &crate::mcp_servers::execution::RunMcpSnapshotParams {
                tenant_id,
                caller: creator.user_auth(),
                workflow_id: workflow_id.map(|id| id.as_uuid()),
                workflow: &workflow,
                run_id: run_id.as_uuid(),
                mcp_server_ids,
                now,
            },
        )
        .await?;

        self.insert_run_llm_providers_tx(tx, tenant_id, run_id.as_uuid(), &validated_llm, now)
            .await?;

        self.snapshot_run_skills_tx(tx, tenant_id, run_id, &skill_entries, now)
            .await?;

        let base_rev_id = RevisionId::new();
        sqlx::query(
            "INSERT INTO workspace_revisions ( \
                id, run_id, repo_url, base_commit_sha, revision_ref, created_at \
             ) VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(base_rev_id.as_uuid())
        .bind(run_id.as_uuid())
        .bind(&repo_url)
        .bind(req.base_commit_sha.as_str())
        .bind(req.base_commit_sha.as_str())
        .bind(now)
        .execute(&mut **tx)
        .await
        .map_err(map_sqlx_err)?;

        let task_id = TaskId::new();
        insert_workflow_task_tx(
            tx,
            task_id,
            run_id,
            &initial_state,
            1,
            TaskStatus::Ready,
            initial_policy,
            Some(base_rev_id.as_uuid()),
            serde_json::json!({ "prompt": req.prompt }),
            now,
        )
        .await?;

        push_event_tx(
            tx,
            run_id,
            Some(task_id),
            "RunCreated",
            serde_json::json!({ "workflow_name": workflow_name }),
            now,
        )
        .await?;

        Ok(WorkflowRun {
            id: run_id,
            tenant_id,
            workflow_id,
            workflow_revision,
            workflow_name,
            workflow_yaml,
            workflow_sha256,
            repo_url,
            repository_id: repository.as_ref().map(|r| r.id),
            environment,
            requested_by: creator.actor_label().to_owned(),
            work_item_id,
            origin,
            change_request_url: None,
            base_commit_sha: req.base_commit_sha.clone(),
            prompt: req.prompt.clone(),
            verify_command: req.verify_command.clone(),
            status: RunStatus::Pending,
            limits,
            transitions_count: 0,
            active_seconds: 0,
            cost_usd: CostUsd::ZERO,
            created_at: now,
            updated_at: now,
            wall_clock_deadline_at,
        })
    }
}
