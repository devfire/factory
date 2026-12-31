use async_trait::async_trait;
use std::collections::BTreeMap;
use std::time::Duration;

use chrono::{DateTime, Utc};
use factory_core::dsl_exec;
use factory_core::error::RunStoreError;
use factory_core::identity::AuthContext;
use factory_core::ids::{
    ApprovalId, CommitSha, IdempotencyKey, RepositoryId, RevisionId, RunId, Sha256Hex, StateName,
    TaskId, WorkflowId,
};
use factory_core::intake::RunWorkOrigin;
use factory_core::llm_provider::LlmProviderKind;
use factory_core::model::{
    ApprovalDecision, ApprovalRequest, CostUsd, CreateRunRequest, IdempotencyPolicy,
    IdempotentOutcome, RunCreator, RunEventKind, RunLimits, RunStatus, RunTarget,
    RunWorkflowSource, TaskStatus, WorkflowRun,
};
use factory_core::ports::RunControlStore;
use factory_core::repository::WorkflowPolicy;
use serde::Serialize;
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use crate::PgStore;
use crate::db::{
    IdempotencyClaim, checked_deadline, claim_idempotency_tx, complete_idempotency_tx, encode_json,
    fingerprint_json, insert_workflow_task_tx, map_sqlx_err, push_event_tx, run_idempotent_tx,
};
use crate::llm_providers::parse_llm_kind;
use crate::repositories::lock_repository_tx;
use crate::trace_export::require_destinations_tx;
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
fn run_fingerprint(req: &CreateRunRequest) -> Result<Sha256Hex, RunStoreError> {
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
    fingerprint_json(&(body, llm_provider_ids, mcp_server_ids)).map_err(Into::into)
}

#[async_trait]
impl RunControlStore for PgStore {
    async fn create_run_idempotent(
        &self,
        auth: &AuthContext,
        idempotency_key: &IdempotencyKey,
        req: &CreateRunRequest,
        now: DateTime<Utc>,
    ) -> Result<IdempotentOutcome<WorkflowRun>, RunStoreError> {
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

    async fn decide_approval_idempotent(
        &self,
        auth: &AuthContext,
        idempotency_key: &IdempotencyKey,
        run_id: RunId,
        approval_id: ApprovalId,
        decision: &ApprovalDecision,
        now: DateTime<Utc>,
    ) -> Result<IdempotentOutcome<ApprovalRequest>, RunStoreError> {
        self.decide_approval_idempotent_inner(
            auth,
            idempotency_key,
            run_id,
            approval_id,
            decision,
            now,
        )
        .await
    }

    async fn cancel_run_idempotent(
        &self,
        auth: &AuthContext,
        idempotency_key: &IdempotencyKey,
        run_id: RunId,
        now: DateTime<Utc>,
    ) -> Result<factory_core::ports::CancelRunOutcome, RunStoreError> {
        self.cancel_run_idempotent_inner(auth, idempotency_key, run_id, now)
            .await
    }
}

impl PgStore {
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
    ) -> Result<WorkflowRun, RunStoreError> {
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
                let run = self.insert_run_in_tx(tx, creator, req, origin, now).await?;
                complete_idempotency_tx(tx, scope, idempotency_key, &run, "run").await?;
                Ok(run)
            }
        }
    }

    async fn insert_run_in_tx(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        creator: RunCreator<'_>,
        req: &CreateRunRequest,
        origin: Option<RunWorkOrigin>,
        now: DateTime<Utc>,
    ) -> Result<WorkflowRun, RunStoreError> {
        let tenant_id = creator.tenant_id();

        // Validate inside the transaction, after the idempotency replay
        // lookup: a provider deleted/disabled after the original creation
        // must not break replays, and `FOR SHARE` prevents a concurrent
        // deletion from surfacing as a raw FK 23503 on insert below.
        let mut validated_llm = self
            .validate_conn_ids_tx(tx, tenant_id, req.llm_provider_ids.as_slice())
            .await?;

        let target = resolve_run_target_tx(tx, &creator, req).await?;
        let source = resolve_workflow_source_tx(tx, tenant_id, &req.workflow).await?;
        if let Some(saved_workflow_id) = source.workflow_id {
            validated_llm.extend(bound_llm_providers_tx(tx, tenant_id, saved_workflow_id).await?);
        }

        let (workflow, workflow_sha256) = dsl_exec::parse_workflow(&source.yaml)?;
        dsl_exec::check_command_states_have_command(&workflow, &req.verify_command)?;
        if let RunTarget::Url(url) = &req.target {
            dsl_exec::check_bare_url_publication(&workflow, url)?;
        }
        let (initial_state, initial_policy) = dsl_exec::initial_state_for(&workflow)?;
        // Publishing checked a saved workflow's names, and runs nobody is
        // there to correct (schedules, intake) must not fail on them.
        if source.workflow_id.is_none() && creator.user_auth().is_some() {
            require_destinations_tx(tx, tenant_id, &workflow.trace_destinations).await?;
        }
        // Resolve tenant skills inside the creation transaction so the
        // snapshot below captures exactly what the workflow referenced
        // (or every tenant skill when a task omits `skills`).
        let skill_entries = self
            .resolve_run_snapshot_entries_tx(tx, tenant_id, &workflow)
            .await?;

        let wall_clock_deadline_at = checked_deadline(
            now,
            Duration::from_secs(target.limits.max_wall_clock_seconds()),
            "wall clock",
        )?;
        let run = WorkflowRun {
            id: RunId::new(),
            tenant_id,
            workflow_id: source.workflow_id,
            workflow_revision: source.revision,
            workflow_name: source.name,
            workflow_yaml: source.yaml,
            workflow_sha256,
            repo_url: target.repo_url,
            repository_id: target.repository_id,
            environment: target.environment,
            requested_by: creator.actor_label().to_owned(),
            work_item_id: origin.as_ref().map(|o| o.work_item_id),
            origin,
            change_request_url: None,
            base_commit_sha: req.base_commit_sha.clone(),
            prompt: req.prompt.clone(),
            verify_command: req.verify_command.clone(),
            status: RunStatus::Pending,
            limits: target.limits,
            transitions_count: 0,
            active_seconds: 0,
            cost_usd: CostUsd::ZERO,
            created_at: now,
            updated_at: now,
            wall_clock_deadline_at,
        };
        insert_run_row_tx(tx, &creator, &run, &workflow.trace_destinations).await?;

        self.resolve_and_snapshot_run_mcp_servers_tx(
            tx,
            &crate::mcp_servers::execution::RunMcpSnapshotParams {
                tenant_id,
                caller: creator.user_auth(),
                workflow_id: run.workflow_id.map(|id| id.as_uuid()),
                workflow: &workflow,
                run_id: run.id.as_uuid(),
                mcp_server_ids: req.mcp_server_ids.as_slice(),
                now,
            },
        )
        .await?;
        self.insert_run_llm_providers_tx(tx, tenant_id, run.id.as_uuid(), &validated_llm, now)
            .await?;
        self.snapshot_run_skills_tx(tx, tenant_id, run.id, &skill_entries, now)
            .await?;

        seed_first_task_tx(tx, &run, &initial_state, initial_policy).await?;
        Ok(run)
    }
}

/// What a run executes against, after repository policy has been applied.
struct ResolvedTarget {
    repository_id: Option<RepositoryId>,
    repo_url: String,
    environment: BTreeMap<String, String>,
    limits: RunLimits,
}

/// Enforces permissions, policy and budgets of a registered repository in the
/// same transaction that creates the run.
async fn resolve_run_target_tx(
    tx: &mut Transaction<'_, Postgres>,
    creator: &RunCreator<'_>,
    req: &CreateRunRequest,
) -> Result<ResolvedTarget, RunStoreError> {
    let id = match &req.target {
        RunTarget::Url(url) => {
            return Ok(ResolvedTarget {
                repository_id: None,
                repo_url: url.clone(),
                environment: BTreeMap::new(),
                limits: req.limits.clone(),
            });
        }
        RunTarget::Repository(id) => *id,
    };
    let found = lock_repository_tx(tx, creator.tenant_id(), id).await?;
    let settings = &found.settings;
    // Interactive user runs enforce `run_access`; system runs
    // (schedules, security alerts, external sources) are already
    // admin-authorized via their enabled rule/schedule.
    if let Some(auth) = creator.user_auth()
        && !settings.run_access.permits(auth)
    {
        return Err(RunStoreError::Forbidden {
            reason: "you may not start runs against this repository".to_owned(),
        });
    }
    if settings.workflow_policy == WorkflowPolicy::SavedOnly
        && matches!(req.workflow, RunWorkflowSource::Inline { .. })
    {
        return Err(RunStoreError::Forbidden {
            reason: "this repository only runs saved workflows".to_owned(),
        });
    }
    Ok(ResolvedTarget {
        repository_id: Some(found.id),
        repo_url: found.clone_url.clone(),
        environment: settings.environment.clone(),
        limits: settings.limits.clamp(&req.limits)?,
    })
}

/// The workflow text a run snapshots; inline workflows have no id or revision.
struct ResolvedSource {
    workflow_id: Option<WorkflowId>,
    revision: Option<u32>,
    name: String,
    yaml: String,
}

async fn resolve_workflow_source_tx(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: Uuid,
    source: &RunWorkflowSource,
) -> Result<ResolvedSource, RunStoreError> {
    match source {
        RunWorkflowSource::Inline {
            workflow_name,
            workflow_yaml,
        } => Ok(ResolvedSource {
            workflow_id: None,
            revision: None,
            name: workflow_name.clone(),
            yaml: workflow_yaml.clone(),
        }),
        RunWorkflowSource::Saved {
            workflow_id,
            revision,
        } => {
            let resolved =
                resolve_saved_workflow_tx(tx, tenant_id, *workflow_id, *revision).await?;
            Ok(ResolvedSource {
                workflow_id: Some(resolved.workflow_id),
                revision: Some(resolved.revision),
                name: resolved.workflow_name,
                yaml: resolved.workflow_yaml,
            })
        }
    }
}

/// A saved workflow's current LLM bindings, snapshotted onto the run (in this
/// transaction) so a later admin rebind cannot change which connection an
/// in-flight run bills. Inline runs already snapshot the submitter's explicit
/// `llm_provider_ids`.
async fn bound_llm_providers_tx(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: Uuid,
    workflow_id: WorkflowId,
) -> Result<Vec<(Uuid, LlmProviderKind)>, RunStoreError> {
    let bound = sqlx::query_as::<_, (Uuid, String)>(
        "SELECT llm_provider_id, kind FROM workflow_llm_providers \
         WHERE tenant_id = $1 AND workflow_id = $2 ORDER BY created_at, llm_provider_id",
    )
    .bind(tenant_id)
    .bind(workflow_id.as_uuid())
    .fetch_all(&mut **tx)
    .await
    .map_err(map_sqlx_err)?;
    bound
        .into_iter()
        .map(|(id, kind)| Ok((id, parse_llm_kind("workflow_llm_providers", &kind)?)))
        .collect()
}

async fn insert_run_row_tx(
    tx: &mut Transaction<'_, Postgres>,
    creator: &RunCreator<'_>,
    run: &WorkflowRun,
    trace_destinations: &[String],
) -> Result<(), RunStoreError> {
    let workflow_revision = run
        .workflow_revision
        .map(|rev| {
            i32::try_from(rev).map_err(|_| RunStoreError::InvalidTransition {
                reason: format!("workflow revision {rev} out of range"),
            })
        })
        .transpose()?;
    let source_issue_json = run.origin.as_ref().map(encode_json).transpose()?;

    sqlx::query(
        "INSERT INTO workflow_runs ( \
            tenant_id, created_by_user_id, sod_blocked_user_id, \
            id, workflow_id, workflow_revision, workflow_name, workflow_yaml, workflow_sha256, \
            repo_url, base_commit_sha, prompt, verify_command_json, status, status_detail_json, \
            limits_json, transitions_count, active_seconds, cost_usd, created_at, updated_at, \
            wall_clock_deadline_at, llm_providers_snapshotted, \
            repository_id, environment_json, requested_by, work_item_id, source_issue_json, \
            trace_destinations \
         ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, 'pending', '{}'::jsonb, $14, 0, 0, 0, $15, $15, $16, true, $17, $18, $19, $20, $21, $22)",
    )
    .bind(run.tenant_id)
    .bind(creator.created_by_user_id())
    .bind(creator.sod_blocked_user_id())
    .bind(run.id.as_uuid())
    .bind(run.workflow_id.map(|id| id.as_uuid()))
    .bind(workflow_revision)
    .bind(&run.workflow_name)
    .bind(&run.workflow_yaml)
    .bind(run.workflow_sha256.as_str())
    .bind(&run.repo_url)
    .bind(run.base_commit_sha.as_str())
    .bind(&run.prompt)
    .bind(encode_json(&run.verify_command)?)
    .bind(encode_json(&run.limits)?)
    .bind(run.created_at)
    .bind(run.wall_clock_deadline_at)
    .bind(run.repository_id.map(|id| id.as_uuid()))
    .bind(sqlx::types::Json(&run.environment))
    .bind(&run.requested_by)
    .bind(run.work_item_id.map(|id| id.as_uuid()))
    .bind(source_issue_json)
    .bind(trace_destinations)
    .execute(&mut **tx)
    .await
    .map_err(map_sqlx_err)?;
    Ok(())
}

/// Records the base workspace revision, the initial task and `RunCreated`.
async fn seed_first_task_tx(
    tx: &mut Transaction<'_, Postgres>,
    run: &WorkflowRun,
    initial_state: &StateName,
    initial_policy: IdempotencyPolicy,
) -> Result<(), RunStoreError> {
    let base_rev_id = RevisionId::new();
    sqlx::query(
        "INSERT INTO workspace_revisions ( \
            id, run_id, repo_url, base_commit_sha, revision_ref, created_at \
         ) VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(base_rev_id.as_uuid())
    .bind(run.id.as_uuid())
    .bind(&run.repo_url)
    .bind(run.base_commit_sha.as_str())
    .bind(run.base_commit_sha.as_str())
    .bind(run.created_at)
    .execute(&mut **tx)
    .await
    .map_err(map_sqlx_err)?;

    let task_id = TaskId::new();
    insert_workflow_task_tx(
        tx,
        task_id,
        run.id,
        initial_state,
        1,
        TaskStatus::Ready,
        initial_policy,
        Some(base_rev_id.as_uuid()),
        serde_json::json!({ "prompt": run.prompt }),
        run.created_at,
    )
    .await?;

    push_event_tx(
        tx,
        run.id,
        Some(task_id),
        RunEventKind::RunCreated,
        serde_json::json!({ "workflow_name": run.workflow_name }),
        run.created_at,
    )
    .await
}
