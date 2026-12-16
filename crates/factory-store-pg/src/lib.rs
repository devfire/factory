use async_trait::async_trait;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use factory_core::error::{DomainError, StoreError};
use factory_core::ids::{
    ApprovalId, ArtifactId, AttemptId, ExternalExecutionId, IdempotencyKey, LeaseEpoch,
    RelativeArtifactPath, RevisionId, RunId, Sha256Hex, StateName, TaskId, WorkerId,
};
use factory_core::model::{
    ApprovalBinding, ApprovalDecision, ApprovalRequest, ApprovalStatus, Artifact, ClaimedTask,
    CreateRunRequest, IdempotencyPolicy, MAX_ARTIFACT_BYTES, RunEvent, RunLimits, RunStatus,
    StepKind, TaskAttempt, TaskStatus, WorkflowRun, WorkflowTask, WorkspaceRevision,
};
use factory_core::ports::{
    ArtifactStore, CompleteTaskTransition, FailTaskTransition, NextRunAction, RunStore,
    ScheduleRetryTransition, SweepReport,
};
use sqlx::{PgPool, Postgres, Row, Transaction};
use std::time::Duration;
use uuid::Uuid;

/// PostgreSQL-backed implementation of `RunStore` and `ArtifactStore`.
#[derive(Debug, Clone)]
pub struct PgStore {
    pool: PgPool,
}

impl PgStore {
    #[must_use]
    pub const fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    #[must_use]
    pub const fn pool(&self) -> &PgPool {
        &self.pool
    }

    /// Runs embedded SQLx migrations against the configured PostgreSQL database.
    pub async fn migrate(&self) -> Result<(), StoreError> {
        sqlx::migrate!("./migrations")
            .run(&self.pool)
            .await
            .map_err(|e| StoreError::Backend {
                message: format!("database migration failed: {e}"),
                source: Some(Box::new(e)),
            })
    }

    /// Lightweight connectivity check for `/health/ready`.
    pub async fn ping(&self) -> Result<(), StoreError> {
        sqlx::query("SELECT 1")
            .execute(&self.pool)
            .await
            .map_err(map_sqlx_err)?;
        Ok(())
    }
}

fn map_sqlx_err(err: sqlx::Error) -> StoreError {
    StoreError::Backend {
        message: format!("postgres error: {err}"),
        source: Some(Box::new(err)),
    }
}

fn fingerprint_json<T: serde::Serialize>(value: &T) -> Result<Sha256Hex, StoreError> {
    let bytes = serde_json::to_vec(value).map_err(|e| StoreError::Backend {
        message: format!("fingerprint serialization failed: {e}"),
        source: Some(Box::new(e)),
    })?;
    Ok(Sha256Hex::digest_bytes(&bytes))
}

async fn push_event_tx(
    tx: &mut Transaction<'_, Postgres>,
    run_id: RunId,
    task_id: Option<TaskId>,
    event_type: &str,
    payload_json: serde_json::Value,
    now: DateTime<Utc>,
) -> Result<(), StoreError> {
    sqlx::query(
        "INSERT INTO run_events (run_id, task_id, event_type, payload_json, created_at) \
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(run_id.as_uuid())
    .bind(task_id.map(|t| t.as_uuid()))
    .bind(event_type)
    .bind(payload_json)
    .bind(now)
    .execute(&mut **tx)
    .await
    .map_err(map_sqlx_err)?;
    Ok(())
}

fn encode_run_status(status: &RunStatus) -> (&'static str, serde_json::Value) {
    match status {
        RunStatus::Pending => ("pending", serde_json::json!({})),
        RunStatus::Running => ("running", serde_json::json!({})),
        RunStatus::WaitingApproval { approval_id } => (
            "waiting_approval",
            serde_json::json!({ "approval_id": approval_id }),
        ),
        RunStatus::Succeeded => ("succeeded", serde_json::json!({})),
        RunStatus::Failed {
            error_code,
            message,
        } => (
            "failed",
            serde_json::json!({ "error_code": error_code, "message": message }),
        ),
        RunStatus::Cancelled => ("cancelled", serde_json::json!({})),
        RunStatus::TimedOut => ("timed_out", serde_json::json!({})),
    }
}

fn decode_run_status(status: &str, detail: &serde_json::Value) -> Result<RunStatus, StoreError> {
    match status {
        "pending" => Ok(RunStatus::Pending),
        "running" => Ok(RunStatus::Running),
        "waiting_approval" => {
            let approval_id = detail
                .get("approval_id")
                .and_then(|v| serde_json::from_value::<ApprovalId>(v.clone()).ok())
                .ok_or_else(|| StoreError::Backend {
                    message: "waiting_approval row missing approval_id in status_detail_json"
                        .to_owned(),
                    source: None,
                })?;
            Ok(RunStatus::WaitingApproval { approval_id })
        }
        "succeeded" => Ok(RunStatus::Succeeded),
        "failed" => {
            let error_code = detail
                .get("error_code")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("Unknown")
                .to_owned();
            let message = detail
                .get("message")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("")
                .to_owned();
            Ok(RunStatus::Failed {
                error_code,
                message,
            })
        }
        "cancelled" => Ok(RunStatus::Cancelled),
        "timed_out" => Ok(RunStatus::TimedOut),
        other => Err(StoreError::Backend {
            message: format!("unknown run status `{other}`"),
            source: None,
        }),
    }
}

fn row_to_run(row: &sqlx::postgres::PgRow) -> Result<WorkflowRun, StoreError> {
    let id: Uuid = row.try_get("id").map_err(map_sqlx_err)?;
    let workflow_sha_str: String = row.try_get("workflow_sha256").map_err(map_sqlx_err)?;
    let status_str: String = row.try_get("status").map_err(map_sqlx_err)?;
    let detail_json: serde_json::Value = row.try_get("status_detail_json").map_err(map_sqlx_err)?;
    let limits_json: serde_json::Value = row.try_get("limits_json").map_err(map_sqlx_err)?;
    let verify_json: serde_json::Value =
        row.try_get("verify_command_json").map_err(map_sqlx_err)?;
    let transitions_i32: i32 = row.try_get("transitions_count").map_err(map_sqlx_err)?;
    let active_i64: i64 = row.try_get("active_seconds").map_err(map_sqlx_err)?;

    let limits: RunLimits =
        serde_json::from_value(limits_json).map_err(|e| StoreError::Backend {
            message: format!("invalid limits_json: {e}"),
            source: Some(Box::new(e)),
        })?;
    let verify_command: Vec<String> =
        serde_json::from_value(verify_json).map_err(|e| StoreError::Backend {
            message: format!("invalid verify_command_json: {e}"),
            source: Some(Box::new(e)),
        })?;

    Ok(WorkflowRun {
        id: RunId::from_uuid(id),
        workflow_name: row.try_get("workflow_name").map_err(map_sqlx_err)?,
        workflow_sha256: Sha256Hex::parse(&workflow_sha_str)?,
        repo_url: row.try_get("repo_url").map_err(map_sqlx_err)?,
        base_commit_sha: row.try_get("base_commit_sha").map_err(map_sqlx_err)?,
        prompt: row.try_get("prompt").map_err(map_sqlx_err)?,
        verify_command,
        model: row.try_get("model").map_err(map_sqlx_err)?,
        status: decode_run_status(&status_str, &detail_json)?,
        limits,
        transitions_count: u32::try_from(transitions_i32).unwrap_or(0),
        active_seconds: u64::try_from(active_i64).unwrap_or(0),
        cost_usd: row.try_get("cost_usd").map_err(map_sqlx_err)?,
        created_at: row.try_get("created_at").map_err(map_sqlx_err)?,
        updated_at: row.try_get("updated_at").map_err(map_sqlx_err)?,
        wall_clock_deadline_at: row
            .try_get("wall_clock_deadline_at")
            .map_err(map_sqlx_err)?,
    })
}

fn row_to_task(row: &sqlx::postgres::PgRow) -> Result<WorkflowTask, StoreError> {
    let id: Uuid = row.try_get("id").map_err(map_sqlx_err)?;
    let run_id: Uuid = row.try_get("run_id").map_err(map_sqlx_err)?;
    let state_str: String = row.try_get("state_name").map_err(map_sqlx_err)?;
    let visit_i32: i32 = row.try_get("visit_index").map_err(map_sqlx_err)?;
    let status_str: String = row.try_get("status").map_err(map_sqlx_err)?;
    let policy_str: String = row.try_get("idempotency_policy").map_err(map_sqlx_err)?;
    let input_rev: Option<Uuid> = row.try_get("input_revision_id").map_err(map_sqlx_err)?;
    let output_rev: Option<Uuid> = row.try_get("output_revision_id").map_err(map_sqlx_err)?;
    let lease_owner_raw: Option<String> = row.try_get("lease_owner").map_err(map_sqlx_err)?;
    let lease_epoch_i64: i64 = row.try_get("lease_epoch").map_err(map_sqlx_err)?;

    let status = TaskStatus::from_db_str(&status_str).ok_or_else(|| StoreError::Backend {
        message: format!("unknown task status `{status_str}`"),
        source: None,
    })?;
    let idempotency_policy = match policy_str.as_str() {
        "safe_to_repeat" => IdempotencyPolicy::SafeToRepeat,
        "requires_reconciliation" => IdempotencyPolicy::RequiresReconciliation,
        other => {
            return Err(StoreError::Backend {
                message: format!("unknown idempotency_policy `{other}`"),
                source: None,
            });
        }
    };
    let lease_owner = match lease_owner_raw {
        Some(raw) => Some(WorkerId::parse(&raw)?),
        None => None,
    };

    Ok(WorkflowTask {
        id: TaskId::from_uuid(id),
        run_id: RunId::from_uuid(run_id),
        state_name: StateName::parse(&state_str)?,
        visit_index: u32::try_from(visit_i32).unwrap_or(1),
        status,
        idempotency_policy,
        input_revision_id: input_rev.map(RevisionId::from_uuid),
        output_revision_id: output_rev.map(RevisionId::from_uuid),
        input_json: row.try_get("input_json").map_err(map_sqlx_err)?,
        output_json: row.try_get("output_json").map_err(map_sqlx_err)?,
        lease_owner,
        lease_epoch: LeaseEpoch::from_i64(lease_epoch_i64),
        lease_expires_at: row.try_get("lease_expires_at").map_err(map_sqlx_err)?,
        next_run_at: row.try_get("next_run_at").map_err(map_sqlx_err)?,
        created_at: row.try_get("created_at").map_err(map_sqlx_err)?,
        updated_at: row.try_get("updated_at").map_err(map_sqlx_err)?,
    })
}

fn row_to_revision(row: &sqlx::postgres::PgRow) -> Result<WorkspaceRevision, StoreError> {
    let id: Uuid = row.try_get("id").map_err(map_sqlx_err)?;
    let run_id: Uuid = row.try_get("run_id").map_err(map_sqlx_err)?;
    let parent_id: Option<Uuid> = row.try_get("parent_revision_id").map_err(map_sqlx_err)?;
    let created_by: Option<Uuid> = row.try_get("created_by_task_id").map_err(map_sqlx_err)?;
    Ok(WorkspaceRevision {
        id: RevisionId::from_uuid(id),
        run_id: RunId::from_uuid(run_id),
        repo_url: row.try_get("repo_url").map_err(map_sqlx_err)?,
        base_commit_sha: row.try_get("base_commit_sha").map_err(map_sqlx_err)?,
        revision_ref: row.try_get("revision_ref").map_err(map_sqlx_err)?,
        parent_revision_id: parent_id.map(RevisionId::from_uuid),
        created_by_task_id: created_by.map(TaskId::from_uuid),
        created_at: row.try_get("created_at").map_err(map_sqlx_err)?,
    })
}

fn row_to_approval(row: &sqlx::postgres::PgRow) -> Result<ApprovalRequest, StoreError> {
    let id: Uuid = row.try_get("id").map_err(map_sqlx_err)?;
    let run_id: Uuid = row.try_get("run_id").map_err(map_sqlx_err)?;
    let task_id: Uuid = row.try_get("task_id").map_err(map_sqlx_err)?;
    let plan_artifact_id: Uuid = row.try_get("plan_artifact_id").map_err(map_sqlx_err)?;
    let plan_sha: String = row.try_get("plan_sha256").map_err(map_sqlx_err)?;
    let wf_sha: String = row.try_get("workflow_sha256").map_err(map_sqlx_err)?;
    let status_str: String = row.try_get("status").map_err(map_sqlx_err)?;

    let status = ApprovalStatus::from_db_str(&status_str).ok_or_else(|| StoreError::Backend {
        message: format!("unknown approval status `{status_str}`"),
        source: None,
    })?;

    Ok(ApprovalRequest {
        id: ApprovalId::from_uuid(id),
        run_id: RunId::from_uuid(run_id),
        task_id: TaskId::from_uuid(task_id),
        binding: ApprovalBinding {
            plan_artifact_id: ArtifactId::from_uuid(plan_artifact_id),
            plan_sha256: Sha256Hex::parse(&plan_sha)?,
            base_commit_sha: row.try_get("base_commit_sha").map_err(map_sqlx_err)?,
            workflow_sha256: Sha256Hex::parse(&wf_sha)?,
        },
        prompt: row.try_get("prompt").map_err(map_sqlx_err)?,
        status,
        reviewer: row.try_get("reviewer").map_err(map_sqlx_err)?,
        feedback: row.try_get("feedback").map_err(map_sqlx_err)?,
        created_at: row.try_get("created_at").map_err(map_sqlx_err)?,
        expires_at: row.try_get("expires_at").map_err(map_sqlx_err)?,
        resolved_at: row.try_get("resolved_at").map_err(map_sqlx_err)?,
    })
}

#[async_trait]
impl RunStore for PgStore {
    async fn create_run_idempotent(
        &self,
        idempotency_key: &IdempotencyKey,
        req: &CreateRunRequest,
        now: DateTime<Utc>,
    ) -> Result<WorkflowRun, StoreError> {
        let scope = "create_run";
        let fingerprint = fingerprint_json(req)?;
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;

        let inserted = sqlx::query(
            "INSERT INTO idempotency_keys (scope, key, request_fingerprint, state, created_at) \
             VALUES ($1, $2, $3, 'in_progress', $4) \
             ON CONFLICT (scope, key) DO NOTHING",
        )
        .bind(scope)
        .bind(idempotency_key.as_str())
        .bind(fingerprint.as_str())
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        if inserted.rows_affected() == 0 {
            let existing = sqlx::query(
                "SELECT request_fingerprint, state, response_json \
                 FROM idempotency_keys WHERE scope = $1 AND key = $2",
            )
            .bind(scope)
            .bind(idempotency_key.as_str())
            .fetch_one(&mut *tx)
            .await
            .map_err(map_sqlx_err)?;
            tx.rollback().await.map_err(map_sqlx_err)?;

            let existing_fp: String = existing
                .try_get("request_fingerprint")
                .map_err(map_sqlx_err)?;
            if existing_fp != fingerprint.as_str() {
                return Err(StoreError::IdempotencyConflict {
                    scope: scope.to_owned(),
                    key: idempotency_key.as_str().to_owned(),
                });
            }
            let state: String = existing.try_get("state").map_err(map_sqlx_err)?;
            let resp: Option<serde_json::Value> =
                existing.try_get("response_json").map_err(map_sqlx_err)?;
            if state == "completed" {
                if let Some(val) = resp {
                    let run: WorkflowRun =
                        serde_json::from_value(val).map_err(|e| StoreError::Backend {
                            message: format!("cached run decode failed: {e}"),
                            source: Some(Box::new(e)),
                        })?;
                    return Ok(run);
                }
            }
            return Err(StoreError::IdempotencyInProgress {
                scope: scope.to_owned(),
                key: idempotency_key.as_str().to_owned(),
            });
        }

        let run_id = RunId::new();
        let workflow_sha256 = Sha256Hex::digest_bytes(req.workflow_yaml.as_bytes());
        let wall_secs = i64::try_from(req.limits.max_wall_clock_seconds).unwrap_or(i64::MAX);
        let wall_clock_deadline_at = now + ChronoDuration::seconds(wall_secs);
        let limits_json = serde_json::to_value(&req.limits).map_err(|e| StoreError::Backend {
            message: format!("limits serialize failed: {e}"),
            source: Some(Box::new(e)),
        })?;
        let verify_json =
            serde_json::to_value(&req.verify_command).map_err(|e| StoreError::Backend {
                message: format!("verify_command serialize failed: {e}"),
                source: Some(Box::new(e)),
            })?;

        sqlx::query(
            "INSERT INTO workflow_runs ( \
                id, workflow_name, workflow_yaml, workflow_sha256, repo_url, base_commit_sha, \
                prompt, verify_command_json, model, status, status_detail_json, limits_json, \
                transitions_count, active_seconds, cost_usd, created_at, updated_at, wall_clock_deadline_at \
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 'pending', '{}'::jsonb, $10, 0, 0, 0.0, $11, $11, $12)",
        )
        .bind(run_id.as_uuid())
        .bind(&req.workflow_name)
        .bind(&req.workflow_yaml)
        .bind(workflow_sha256.as_str())
        .bind(&req.repo_url)
        .bind(&req.base_commit_sha)
        .bind(&req.prompt)
        .bind(verify_json)
        .bind(&req.model)
        .bind(limits_json)
        .bind(now)
        .bind(wall_clock_deadline_at)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        let base_rev_id = RevisionId::new();
        sqlx::query(
            "INSERT INTO workspace_revisions ( \
                id, run_id, repo_url, base_commit_sha, revision_ref, created_at \
             ) VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(base_rev_id.as_uuid())
        .bind(run_id.as_uuid())
        .bind(&req.repo_url)
        .bind(&req.base_commit_sha)
        .bind(&req.base_commit_sha)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        let task_id = TaskId::new();
        sqlx::query(
            "INSERT INTO workflow_tasks ( \
                id, run_id, state_name, visit_index, status, idempotency_policy, \
                input_revision_id, input_json, lease_epoch, created_at, updated_at \
             ) VALUES ($1, $2, $3, 1, 'ready', $4, $5, $6, 0, $7, $7)",
        )
        .bind(task_id.as_uuid())
        .bind(run_id.as_uuid())
        .bind(StepKind::DraftPlan.as_state_name())
        .bind(StepKind::DraftPlan.idempotency_policy().as_db_str())
        .bind(base_rev_id.as_uuid())
        .bind(serde_json::json!({ "prompt": req.prompt }))
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        push_event_tx(
            &mut tx,
            run_id,
            Some(task_id),
            "RunCreated",
            serde_json::json!({ "workflow_name": req.workflow_name }),
            now,
        )
        .await?;

        let run = WorkflowRun {
            id: run_id,
            workflow_name: req.workflow_name.clone(),
            workflow_sha256,
            repo_url: req.repo_url.clone(),
            base_commit_sha: req.base_commit_sha.clone(),
            prompt: req.prompt.clone(),
            verify_command: req.verify_command.clone(),
            model: req.model.clone(),
            status: RunStatus::Pending,
            limits: req.limits.clone(),
            transitions_count: 0,
            active_seconds: 0,
            cost_usd: 0.0,
            created_at: now,
            updated_at: now,
            wall_clock_deadline_at,
        };

        let response_json = serde_json::to_value(&run).map_err(|e| StoreError::Backend {
            message: format!("run serialize failed: {e}"),
            source: Some(Box::new(e)),
        })?;
        sqlx::query(
            "UPDATE idempotency_keys SET state = 'completed', response_json = $1 \
             WHERE scope = $2 AND key = $3",
        )
        .bind(response_json)
        .bind(scope)
        .bind(idempotency_key.as_str())
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(run)
    }

    async fn claim_next_task(
        &self,
        worker_id: &WorkerId,
        lease_ttl: Duration,
        now: DateTime<Utc>,
    ) -> Result<Option<ClaimedTask>, StoreError> {
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;

        let maybe_row = sqlx::query(
            "SELECT * FROM workflow_tasks \
             WHERE status = 'ready' \
             ORDER BY created_at ASC, id ASC \
             FOR UPDATE SKIP LOCKED \
             LIMIT 1",
        )
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        let Some(row) = maybe_row else {
            tx.rollback().await.map_err(map_sqlx_err)?;
            return Ok(None);
        };

        let mut task = row_to_task(&row)?;
        let new_epoch = task.lease_epoch.next();
        let lease_secs = i64::try_from(lease_ttl.as_secs()).unwrap_or(60);
        let lease_expires_at = now + ChronoDuration::seconds(lease_secs);

        sqlx::query(
            "UPDATE workflow_tasks \
             SET status = 'running', lease_owner = $1, lease_epoch = $2, \
                 lease_expires_at = $3, last_heartbeat_at = $4, updated_at = $4 \
             WHERE id = $5",
        )
        .bind(worker_id.as_str())
        .bind(new_epoch.as_i64())
        .bind(lease_expires_at)
        .bind(now)
        .bind(task.id.as_uuid())
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        task.status = TaskStatus::Running;
        task.lease_owner = Some(worker_id.clone());
        task.lease_epoch = new_epoch;
        task.lease_expires_at = Some(lease_expires_at);
        task.updated_at = now;

        sqlx::query(
            "UPDATE workflow_runs SET status = 'running', updated_at = $1 \
             WHERE id = $2 AND status = 'pending'",
        )
        .bind(now)
        .bind(task.run_id.as_uuid())
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        let run_row = sqlx::query("SELECT * FROM workflow_runs WHERE id = $1")
            .bind(task.run_id.as_uuid())
            .fetch_one(&mut *tx)
            .await
            .map_err(map_sqlx_err)?;
        let run = row_to_run(&run_row)?;

        let input_revision = if let Some(rev_id) = task.input_revision_id {
            let rev_row = sqlx::query("SELECT * FROM workspace_revisions WHERE id = $1")
                .bind(rev_id.as_uuid())
                .fetch_optional(&mut *tx)
                .await
                .map_err(map_sqlx_err)?;
            rev_row.as_ref().map(row_to_revision).transpose()?
        } else {
            None
        };

        push_event_tx(
            &mut tx,
            task.run_id,
            Some(task.id),
            "TaskClaimed",
            serde_json::json!({
                "worker_id": worker_id.as_str(),
                "lease_epoch": new_epoch.as_i64(),
                "state_name": task.state_name.as_str(),
            }),
            now,
        )
        .await?;

        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(Some(ClaimedTask {
            run,
            task,
            input_revision,
            lease_owner: worker_id.clone(),
            lease_epoch: new_epoch,
        }))
    }

    async fn renew_lease(
        &self,
        task_id: TaskId,
        lease_owner: &WorkerId,
        lease_epoch: LeaseEpoch,
        lease_ttl: Duration,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        let lease_secs = i64::try_from(lease_ttl.as_secs()).unwrap_or(60);
        let lease_expires_at = now + ChronoDuration::seconds(lease_secs);

        let res = sqlx::query(
            "UPDATE workflow_tasks \
             SET lease_expires_at = $1, last_heartbeat_at = $2, updated_at = $2 \
             WHERE id = $3 AND status = 'running' AND lease_owner = $4 AND lease_epoch = $5",
        )
        .bind(lease_expires_at)
        .bind(now)
        .bind(task_id.as_uuid())
        .bind(lease_owner.as_str())
        .bind(lease_epoch.as_i64())
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_err)?;

        if res.rows_affected() == 0 {
            return Err(StoreError::StaleLease {
                task_id,
                expected: lease_epoch,
            });
        }
        Ok(())
    }

    async fn record_attempt_started(
        &self,
        task_id: TaskId,
        lease_owner: &WorkerId,
        lease_epoch: LeaseEpoch,
        external_id: &ExternalExecutionId,
        now: DateTime<Utc>,
    ) -> Result<TaskAttempt, StoreError> {
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;

        let owner_check = sqlx::query(
            "SELECT 1 FROM workflow_tasks \
             WHERE id = $1 AND status = 'running' AND lease_owner = $2 AND lease_epoch = $3",
        )
        .bind(task_id.as_uuid())
        .bind(lease_owner.as_str())
        .bind(lease_epoch.as_i64())
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        if owner_check.is_none() {
            tx.rollback().await.map_err(map_sqlx_err)?;
            return Err(StoreError::StaleLease {
                task_id,
                expected: lease_epoch,
            });
        }

        let count_row =
            sqlx::query("SELECT COUNT(*)::int AS cnt FROM task_attempts WHERE task_id = $1")
                .bind(task_id.as_uuid())
                .fetch_one(&mut *tx)
                .await
                .map_err(map_sqlx_err)?;
        let cnt: i32 = count_row.try_get("cnt").map_err(map_sqlx_err)?;
        let attempt_num_i32 = cnt.saturating_add(1);
        let attempt_id = AttemptId::new();

        sqlx::query(
            "INSERT INTO task_attempts (id, task_id, attempt_number, external_execution_id, status, started_at) \
             VALUES ($1, $2, $3, $4, 'running', $5)",
        )
        .bind(attempt_id.as_uuid())
        .bind(task_id.as_uuid())
        .bind(attempt_num_i32)
        .bind(external_id.as_str())
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(TaskAttempt {
            id: attempt_id,
            task_id,
            attempt_number: u32::try_from(attempt_num_i32).unwrap_or(1),
            external_execution_id: external_id.clone(),
            status: "running".to_owned(),
            exit_code: None,
            cost_usd: None,
            error_kind: None,
            started_at: now,
            finished_at: None,
        })
    }

    async fn record_attempt_finished(
        &self,
        attempt_id: AttemptId,
        status: &str,
        exit_code: Option<i32>,
        cost_usd: Option<f64>,
        error_kind: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        sqlx::query(
            "UPDATE task_attempts \
             SET status = $1, exit_code = $2, cost_usd = $3, error_kind = $4, finished_at = $5 \
             WHERE id = $6",
        )
        .bind(status)
        .bind(exit_code)
        .bind(cost_usd)
        .bind(error_kind)
        .bind(now)
        .bind(attempt_id.as_uuid())
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        Ok(())
    }

    async fn complete_task_fenced(
        &self,
        transition: CompleteTaskTransition,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;

        let task_row = sqlx::query(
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

        let state_name: String = task_row.try_get("state_name").map_err(map_sqlx_err)?;
        let prev_input_rev: Option<Uuid> =
            task_row.try_get("input_revision_id").map_err(map_sqlx_err)?;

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

        let active_delta_i64 = i64::try_from(transition.active_seconds_delta).unwrap_or(0);

        match transition.next {
            NextRunAction::ScheduleTask {
                state_name: next_state,
                input_json,
                use_output_revision,
            } => {
                let count_row = sqlx::query(
                    "SELECT COUNT(*)::int AS cnt FROM workflow_tasks \
                     WHERE run_id = $1 AND state_name = $2",
                )
                .bind(transition.run_id.as_uuid())
                .bind(next_state.as_str())
                .fetch_one(&mut *tx)
                .await
                .map_err(map_sqlx_err)?;
                let cnt: i32 = count_row.try_get("cnt").map_err(map_sqlx_err)?;
                let policy = StepKind::from_state_name(next_state.as_str())
                    .map_or(IdempotencyPolicy::SafeToRepeat, |k| k.idempotency_policy());
                let next_rev = if use_output_revision {
                    output_rev_id.or(prev_input_rev)
                } else {
                    prev_input_rev
                };
                let next_task_id = TaskId::new();
                sqlx::query(
                    "INSERT INTO workflow_tasks ( \
                        id, run_id, state_name, visit_index, status, idempotency_policy, \
                        input_revision_id, input_json, lease_epoch, created_at, updated_at \
                     ) VALUES ($1, $2, $3, $4, 'ready', $5, $6, $7, 0, $8, $8)",
                )
                .bind(next_task_id.as_uuid())
                .bind(transition.run_id.as_uuid())
                .bind(next_state.as_str())
                .bind(cnt.saturating_add(1))
                .bind(policy.as_db_str())
                .bind(next_rev)
                .bind(input_json)
                .bind(now)
                .execute(&mut *tx)
                .await
                .map_err(map_sqlx_err)?;

                sqlx::query(
                    "UPDATE workflow_runs \
                     SET transitions_count = transitions_count + 1, \
                         active_seconds = active_seconds + $1, \
                         cost_usd = cost_usd + $2, updated_at = $3 \
                     WHERE id = $4",
                )
                .bind(active_delta_i64)
                .bind(transition.cost_delta_usd)
                .bind(now)
                .bind(transition.run_id.as_uuid())
                .execute(&mut *tx)
                .await
                .map_err(map_sqlx_err)?;
            }
            NextRunAction::WaitForApproval {
                binding,
                prompt,
                timeout,
            } => {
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
                .bind(transition.run_id.as_uuid())
                .bind(StepKind::WaitForApproval.as_state_name())
                .bind(prev_input_rev)
                .bind(serde_json::json!({ "approval_id": approval_id }))
                .bind(now)
                .execute(&mut *tx)
                .await
                .map_err(map_sqlx_err)?;

                sqlx::query(
                    "INSERT INTO approval_requests ( \
                        id, run_id, task_id, plan_artifact_id, plan_sha256, \
                        base_commit_sha, workflow_sha256, prompt, status, created_at, expires_at \
                     ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'pending', $9, $10)",
                )
                .bind(approval_id.as_uuid())
                .bind(transition.run_id.as_uuid())
                .bind(gate_task_id.as_uuid())
                .bind(binding.plan_artifact_id.as_uuid())
                .bind(binding.plan_sha256.as_str())
                .bind(&binding.base_commit_sha)
                .bind(binding.workflow_sha256.as_str())
                .bind(&prompt)
                .bind(now)
                .bind(expires_at)
                .execute(&mut *tx)
                .await
                .map_err(map_sqlx_err)?;

                let (status_str, detail_json) =
                    encode_run_status(&RunStatus::WaitingApproval { approval_id });
                sqlx::query(
                    "UPDATE workflow_runs \
                     SET status = $1, status_detail_json = $2, \
                         transitions_count = transitions_count + 1, \
                         active_seconds = active_seconds + $3, \
                         cost_usd = cost_usd + $4, updated_at = $5 \
                     WHERE id = $6",
                )
                .bind(status_str)
                .bind(detail_json)
                .bind(active_delta_i64)
                .bind(transition.cost_delta_usd)
                .bind(now)
                .bind(transition.run_id.as_uuid())
                .execute(&mut *tx)
                .await
                .map_err(map_sqlx_err)?;

                push_event_tx(
                    &mut tx,
                    transition.run_id,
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
            }
            NextRunAction::FinishRun { status } => {
                let (status_str, detail_json) = encode_run_status(&status);
                sqlx::query(
                    "UPDATE workflow_runs \
                     SET status = $1, status_detail_json = $2, \
                         transitions_count = transitions_count + 1, \
                         active_seconds = active_seconds + $3, \
                         cost_usd = cost_usd + $4, updated_at = $5 \
                     WHERE id = $6",
                )
                .bind(status_str)
                .bind(detail_json)
                .bind(active_delta_i64)
                .bind(transition.cost_delta_usd)
                .bind(now)
                .bind(transition.run_id.as_uuid())
                .execute(&mut *tx)
                .await
                .map_err(map_sqlx_err)?;

                push_event_tx(
                    &mut tx,
                    transition.run_id,
                    Some(transition.task_id),
                    "RunCompleted",
                    serde_json::json!({ "status": status_str }),
                    now,
                )
                .await?;
            }
        }

        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(())
    }

    async fn fail_task_fenced(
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

    async fn schedule_retry_fenced(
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
        .bind(retry.next_run_at).bind(now).bind(retry.task_id.as_uuid())
        .bind(retry.lease_owner.as_str()).bind(retry.lease_epoch.as_i64())
        .execute(&mut *tx).await.map_err(map_sqlx_err)?;
        if updated.rows_affected() == 0 {
            tx.rollback().await.map_err(map_sqlx_err)?;
            return Err(StoreError::StaleLease { task_id: retry.task_id, expected: retry.lease_epoch });
        }
        push_event_tx(
            &mut tx, retry.run_id, Some(retry.task_id), "TaskRetryScheduled",
            serde_json::json!({ "next_run_at": retry.next_run_at, "error_code": retry.error_code, "message": retry.message }),
            now,
        ).await?;
        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(())
    }

    async fn sweep_maintenance(&self, now: DateTime<Utc>, batch_limit: u32) -> Result<SweepReport, StoreError> {
        let limit = i64::from(batch_limit.clamp(1, 500));
        let mut report = SweepReport::default();

        // 1. Reclaim expired running leases (SKIP LOCKED across active-active replicas).
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;
        let expired = sqlx::query(
            "SELECT id, run_id, idempotency_policy FROM workflow_tasks \
             WHERE status = 'running' AND lease_expires_at <= $1 \
             ORDER BY lease_expires_at ASC FOR UPDATE SKIP LOCKED LIMIT $2",
        ).bind(now).bind(limit).fetch_all(&mut *tx).await.map_err(map_sqlx_err)?;
        for row in expired {
            let tid = TaskId::from_uuid(row.try_get("id").map_err(map_sqlx_err)?);
            let rid = RunId::from_uuid(row.try_get("run_id").map_err(map_sqlx_err)?);
            let policy: String = row.try_get("idempotency_policy").map_err(map_sqlx_err)?;
            sqlx::query("UPDATE task_attempts SET status = 'lease_expired', finished_at = $1 WHERE task_id = $2 AND status = 'running'")
                .bind(now).bind(tid.as_uuid()).execute(&mut *tx).await.map_err(map_sqlx_err)?;
            let next_status = if policy == "requires_reconciliation" { "outcome_unknown" } else { "ready" };
            sqlx::query(
                "UPDATE workflow_tasks SET status = $1, lease_owner = NULL, lease_expires_at = NULL, \
                 lease_epoch = lease_epoch + 1, updated_at = $2 WHERE id = $3",
            ).bind(next_status).bind(now).bind(tid.as_uuid()).execute(&mut *tx).await.map_err(map_sqlx_err)?;
            if policy == "requires_reconciliation" {
                let (st, detail) = encode_run_status(&RunStatus::Failed {
                    error_code: "OutcomeUnknown".to_owned(),
                    message: "lease expired on non-idempotent task".to_owned(),
                });
                sqlx::query("UPDATE workflow_runs SET status = $1, status_detail_json = $2, updated_at = $3 WHERE id = $4")
                    .bind(st).bind(detail).bind(now).bind(rid.as_uuid()).execute(&mut *tx).await.map_err(map_sqlx_err)?;
                push_event_tx(&mut tx, rid, Some(tid), "TaskOutcomeUnknown", serde_json::json!({}), now).await?;
                report.marked_outcome_unknown += 1;
            } else {
                push_event_tx(&mut tx, rid, Some(tid), "TaskLeaseExpired", serde_json::json!({"action": "requeued_ready"}), now).await?;
                report.reclaimed_ready += 1;
            }
        }
        tx.commit().await.map_err(map_sqlx_err)?;

        // 2. Promote due retries.
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;
        let due = sqlx::query(
            "SELECT id, run_id FROM workflow_tasks WHERE status = 'retry_scheduled' AND next_run_at <= $1 \
             ORDER BY next_run_at ASC FOR UPDATE SKIP LOCKED LIMIT $2",
        ).bind(now).bind(limit).fetch_all(&mut *tx).await.map_err(map_sqlx_err)?;
        for row in due {
            let tid = TaskId::from_uuid(row.try_get("id").map_err(map_sqlx_err)?);
            let rid = RunId::from_uuid(row.try_get("run_id").map_err(map_sqlx_err)?);
            sqlx::query("UPDATE workflow_tasks SET status = 'ready', next_run_at = NULL, updated_at = $1 WHERE id = $2")
                .bind(now).bind(tid.as_uuid()).execute(&mut *tx).await.map_err(map_sqlx_err)?;
            push_event_tx(&mut tx, rid, Some(tid), "TaskRetryPromoted", serde_json::json!({}), now).await?;
            report.promoted_retries += 1;
        }
        tx.commit().await.map_err(map_sqlx_err)?;

        // 3. Expire pending approvals (serialized with decide_approval_idempotent via FOR UPDATE).
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;
        let approvals = sqlx::query(
            "SELECT id, run_id, task_id FROM approval_requests WHERE status = 'pending' AND expires_at <= $1 \
             ORDER BY expires_at ASC FOR UPDATE SKIP LOCKED LIMIT $2",
        ).bind(now).bind(limit).fetch_all(&mut *tx).await.map_err(map_sqlx_err)?;
        for row in approvals {
            let aid = ApprovalId::from_uuid(row.try_get("id").map_err(map_sqlx_err)?);
            let rid = RunId::from_uuid(row.try_get("run_id").map_err(map_sqlx_err)?);
            let tid = TaskId::from_uuid(row.try_get("task_id").map_err(map_sqlx_err)?);
            sqlx::query("UPDATE approval_requests SET status = 'timed_out', resolved_at = $1 WHERE id = $2")
                .bind(now).bind(aid.as_uuid()).execute(&mut *tx).await.map_err(map_sqlx_err)?;
            sqlx::query("UPDATE workflow_tasks SET status = 'cancelled', updated_at = $1 WHERE id = $2 AND status = 'waiting_approval'")
                .bind(now).bind(tid.as_uuid()).execute(&mut *tx).await.map_err(map_sqlx_err)?;
            sqlx::query("UPDATE workflow_runs SET status = 'timed_out', status_detail_json = '{\"reason\":\"approval_timed_out\"}'::jsonb, updated_at = $1 WHERE id = $2 AND status = 'waiting_approval'")
                .bind(now).bind(rid.as_uuid()).execute(&mut *tx).await.map_err(map_sqlx_err)?;
            push_event_tx(&mut tx, rid, Some(tid), "ApprovalTimedOut", serde_json::json!({"approval_id": aid}), now).await?;
            report.expired_approvals += 1;
        }
        tx.commit().await.map_err(map_sqlx_err)?;

        // 4. Enforce run wall_clock_deadline_at.
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;
        let runs = sqlx::query(
            "SELECT id FROM workflow_runs WHERE status IN ('pending', 'running', 'waiting_approval') \
             AND wall_clock_deadline_at <= $1 ORDER BY wall_clock_deadline_at ASC FOR UPDATE SKIP LOCKED LIMIT $2",
        ).bind(now).bind(limit).fetch_all(&mut *tx).await.map_err(map_sqlx_err)?;
        for row in runs {
            let rid = RunId::from_uuid(row.try_get("id").map_err(map_sqlx_err)?);
            sqlx::query("UPDATE workflow_runs SET status = 'timed_out', status_detail_json = '{\"reason\":\"wall_clock_deadline_exceeded\"}'::jsonb, updated_at = $1 WHERE id = $2")
                .bind(now).bind(rid.as_uuid()).execute(&mut *tx).await.map_err(map_sqlx_err)?;
            sqlx::query(
                "UPDATE workflow_tasks SET status = 'cancelled', lease_owner = NULL, lease_expires_at = NULL, \
                 lease_epoch = lease_epoch + 1, updated_at = $1 \
                 WHERE run_id = $2 AND status IN ('blocked', 'ready', 'running', 'waiting_approval', 'retry_scheduled')",
            ).bind(now).bind(rid.as_uuid()).execute(&mut *tx).await.map_err(map_sqlx_err)?;
            sqlx::query("UPDATE approval_requests SET status = 'timed_out', resolved_at = $1 WHERE run_id = $2 AND status = 'pending'")
                .bind(now).bind(rid.as_uuid()).execute(&mut *tx).await.map_err(map_sqlx_err)?;
            push_event_tx(&mut tx, rid, None, "RunTimedOut", serde_json::json!({"reason": "wall_clock_deadline_exceeded"}), now).await?;
            report.timed_out_runs += 1;
        }
        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(report)
    }

    async fn decide_approval_idempotent(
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

        let inserted = sqlx::query(
            "INSERT INTO idempotency_keys (scope, key, request_fingerprint, state, created_at) \
             VALUES ($1, $2, $3, 'in_progress', $4) \
             ON CONFLICT (scope, key) DO NOTHING",
        )
        .bind(&scope)
        .bind(idempotency_key.as_str())
        .bind(fingerprint.as_str())
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        if inserted.rows_affected() == 0 {
            let existing = sqlx::query(
                "SELECT request_fingerprint, state, response_json \
                 FROM idempotency_keys WHERE scope = $1 AND key = $2",
            )
            .bind(&scope)
            .bind(idempotency_key.as_str())
            .fetch_one(&mut *tx)
            .await
            .map_err(map_sqlx_err)?;
            tx.rollback().await.map_err(map_sqlx_err)?;

            let existing_fp: String = existing
                .try_get("request_fingerprint")
                .map_err(map_sqlx_err)?;
            if existing_fp != fingerprint.as_str() {
                return Err(StoreError::IdempotencyConflict {
                    scope,
                    key: idempotency_key.as_str().to_owned(),
                });
            }
            let state: String = existing.try_get("state").map_err(map_sqlx_err)?;
            let resp: Option<serde_json::Value> =
                existing.try_get("response_json").map_err(map_sqlx_err)?;
            if state == "completed" {
                if let Some(val) = resp {
                    let approval: ApprovalRequest =
                        serde_json::from_value(val).map_err(|e| StoreError::Backend {
                            message: format!("cached approval decode failed: {e}"),
                            source: Some(Box::new(e)),
                        })?;
                    return Ok(approval);
                }
            }
            return Err(StoreError::IdempotencyInProgress {
                scope,
                key: idempotency_key.as_str().to_owned(),
            });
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
             WHERE id = $2 RETURNING input_revision_id",
        )
        .bind(now)
        .bind(approval.task_id.as_uuid())
        .fetch_one(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;
        let input_rev_id: Option<Uuid> =
            gate_rev_row.try_get("input_revision_id").map_err(map_sqlx_err)?;

        let (next_step, input_json, event_type) = match decision {
            ApprovalDecision::Approve { .. } => (
                StepKind::Implement,
                serde_json::json!({
                    "approval_id": approval.id,
                    "binding": approval.binding,
                }),
                "ApprovalGranted",
            ),
            ApprovalDecision::Reject { feedback } => (
                StepKind::DraftPlan,
                serde_json::json!({
                    "approval_feedback": feedback,
                    "rejected_approval_id": approval.id,
                }),
                "ApprovalRejected",
            ),
        };

        let count_row = sqlx::query(
            "SELECT COUNT(*)::int AS cnt FROM workflow_tasks \
             WHERE run_id = $1 AND state_name = $2",
        )
        .bind(run_id.as_uuid())
        .bind(next_step.as_state_name())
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
        .bind(next_step.as_state_name())
        .bind(cnt.saturating_add(1))
        .bind(next_step.idempotency_policy().as_db_str())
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

        let response_json = serde_json::to_value(&approval).map_err(|e| StoreError::Backend {
            message: format!("approval serialize failed: {e}"),
            source: Some(Box::new(e)),
        })?;
        sqlx::query(
            "UPDATE idempotency_keys SET state = 'completed', response_json = $1 \
             WHERE scope = $2 AND key = $3",
        )
        .bind(response_json)
        .bind(&scope)
        .bind(idempotency_key.as_str())
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(approval)
    }

    async fn get_run(&self, run_id: RunId) -> Result<WorkflowRun, StoreError> {
        let row = sqlx::query("SELECT * FROM workflow_runs WHERE id = $1")
            .bind(run_id.as_uuid())
            .fetch_optional(&self.pool)
            .await
            .map_err(map_sqlx_err)?
            .ok_or(StoreError::RunNotFound(run_id))?;
        row_to_run(&row)
    }

    async fn list_runs(&self, limit: u32) -> Result<Vec<WorkflowRun>, StoreError> {
        let limit_i64 = i64::from(limit.min(500));
        let rows =
            sqlx::query("SELECT * FROM workflow_runs ORDER BY created_at DESC LIMIT $1")
                .bind(limit_i64)
                .fetch_all(&self.pool)
                .await
                .map_err(map_sqlx_err)?;
        rows.iter().map(row_to_run).collect()
    }

    async fn list_tasks(&self, run_id: RunId) -> Result<Vec<WorkflowTask>, StoreError> {
        let rows = sqlx::query(
            "SELECT * FROM workflow_tasks WHERE run_id = $1 ORDER BY created_at ASC, id ASC",
        )
        .bind(run_id.as_uuid())
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        rows.iter().map(row_to_task).collect()
    }

    async fn get_latest_approval(
        &self,
        run_id: RunId,
    ) -> Result<Option<ApprovalRequest>, StoreError> {
        let row = sqlx::query(
            "SELECT * FROM approval_requests WHERE run_id = $1 ORDER BY created_at DESC LIMIT 1",
        )
        .bind(run_id.as_uuid())
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        row.as_ref().map(row_to_approval).transpose()
    }

    async fn list_events(
        &self,
        run_id: RunId,
        after_seq: i64,
    ) -> Result<Vec<RunEvent>, StoreError> {
        let rows = sqlx::query(
            "SELECT seq, run_id, task_id, event_type, payload_json, created_at \
             FROM run_events WHERE run_id = $1 AND seq > $2 ORDER BY seq ASC",
        )
        .bind(run_id.as_uuid())
        .bind(after_seq)
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let run_uuid: Uuid = row.try_get("run_id").map_err(map_sqlx_err)?;
            let task_uuid: Option<Uuid> = row.try_get("task_id").map_err(map_sqlx_err)?;
            out.push(RunEvent {
                seq: row.try_get("seq").map_err(map_sqlx_err)?,
                run_id: RunId::from_uuid(run_uuid),
                task_id: task_uuid.map(TaskId::from_uuid),
                event_type: row.try_get("event_type").map_err(map_sqlx_err)?,
                payload_json: row.try_get("payload_json").map_err(map_sqlx_err)?,
                created_at: row.try_get("created_at").map_err(map_sqlx_err)?,
            });
        }
        Ok(out)
    }

    async fn get_revision(&self, revision_id: RevisionId) -> Result<WorkspaceRevision, StoreError> {
        let row = sqlx::query("SELECT * FROM workspace_revisions WHERE id = $1")
            .bind(revision_id.as_uuid())
            .fetch_optional(&self.pool)
            .await
            .map_err(map_sqlx_err)?
            .ok_or_else(|| StoreError::InvalidTransition {
                reason: format!("revision {revision_id} not found"),
            })?;
        row_to_revision(&row)
    }
}

#[async_trait]
impl ArtifactStore for PgStore {
    async fn put_artifact(
        &self,
        run_id: RunId,
        task_id: TaskId,
        logical_path: RelativeArtifactPath,
        content_type: &str,
        body: Vec<u8>,
        now: DateTime<Utc>,
    ) -> Result<Artifact, StoreError> {
        if body.len() > MAX_ARTIFACT_BYTES {
            return Err(StoreError::Domain(DomainError::ArtifactTooLarge {
                path: logical_path.as_str(),
                max_bytes: MAX_ARTIFACT_BYTES,
            }));
        }
        let size_i32 = i32::try_from(body.len()).map_err(|_| {
            StoreError::Domain(DomainError::ArtifactTooLarge {
                path: logical_path.as_str(),
                max_bytes: MAX_ARTIFACT_BYTES,
            })
        })?;
        let artifact_id = ArtifactId::new();
        let sha256 = Sha256Hex::digest_bytes(&body);

        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;
        sqlx::query(
            "INSERT INTO artifacts ( \
                id, run_id, task_id, logical_path, content_type, sha256, size_bytes, body, created_at \
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
        )
        .bind(artifact_id.as_uuid())
        .bind(run_id.as_uuid())
        .bind(task_id.as_uuid())
        .bind(logical_path.as_str())
        .bind(content_type)
        .bind(sha256.as_str())
        .bind(size_i32)
        .bind(&body)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        push_event_tx(
            &mut tx,
            run_id,
            Some(task_id),
            "ArtifactCreated",
            serde_json::json!({
                "artifact_id": artifact_id,
                "logical_path": logical_path.as_str(),
                "sha256": sha256.as_str(),
            }),
            now,
        )
        .await?;

        tx.commit().await.map_err(map_sqlx_err)?;

        Ok(Artifact {
            id: artifact_id,
            run_id,
            task_id,
            logical_path,
            content_type: content_type.to_owned(),
            sha256,
            body,
            created_at: now,
        })
    }

    async fn get_artifact(&self, artifact_id: ArtifactId) -> Result<Artifact, StoreError> {
        let row = sqlx::query("SELECT * FROM artifacts WHERE id = $1")
            .bind(artifact_id.as_uuid())
            .fetch_optional(&self.pool)
            .await
            .map_err(map_sqlx_err)?
            .ok_or(StoreError::ArtifactNotFound(artifact_id))?;

        let run_uuid: Uuid = row.try_get("run_id").map_err(map_sqlx_err)?;
        let task_uuid: Uuid = row.try_get("task_id").map_err(map_sqlx_err)?;
        let path_str: String = row.try_get("logical_path").map_err(map_sqlx_err)?;
        let sha_str: String = row.try_get("sha256").map_err(map_sqlx_err)?;

        Ok(Artifact {
            id: artifact_id,
            run_id: RunId::from_uuid(run_uuid),
            task_id: TaskId::from_uuid(task_uuid),
            logical_path: RelativeArtifactPath::parse(&path_str)?,
            content_type: row.try_get("content_type").map_err(map_sqlx_err)?,
            sha256: Sha256Hex::parse(&sha_str)?,
            body: row.try_get("body").map_err(map_sqlx_err)?,
            created_at: row.try_get("created_at").map_err(map_sqlx_err)?,
        })
    }

    async fn list_artifacts(&self, run_id: RunId) -> Result<Vec<Artifact>, StoreError> {
        let rows =
            sqlx::query("SELECT * FROM artifacts WHERE run_id = $1 ORDER BY created_at ASC, id ASC")
                .bind(run_id.as_uuid())
                .fetch_all(&self.pool)
                .await
                .map_err(map_sqlx_err)?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let id_uuid: Uuid = row.try_get("id").map_err(map_sqlx_err)?;
            let task_uuid: Uuid = row.try_get("task_id").map_err(map_sqlx_err)?;
            let path_str: String = row.try_get("logical_path").map_err(map_sqlx_err)?;
            let sha_str: String = row.try_get("sha256").map_err(map_sqlx_err)?;
            out.push(Artifact {
                id: ArtifactId::from_uuid(id_uuid),
                run_id,
                task_id: TaskId::from_uuid(task_uuid),
                logical_path: RelativeArtifactPath::parse(&path_str)?,
                content_type: row.try_get("content_type").map_err(map_sqlx_err)?,
                sha256: Sha256Hex::parse(&sha_str)?,
                body: row.try_get("body").map_err(map_sqlx_err)?,
                created_at: row.try_get("created_at").map_err(map_sqlx_err)?,
            });
        }
        Ok(out)
    }
}
