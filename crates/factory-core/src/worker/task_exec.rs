use super::WorkerDeps;
use super::commit::{claimed_fence, fail_claimed};
use super::failure_report::{EffectiveCommand, FailureEvidence};
use super::lease::LeaseHeartbeater;
use super::outcome::{OutcomeContext, TaskFailure, handle_task_outcome, route_task_failure};
use crate::dsl_exec;
use crate::error::{HarnessError, HarnessErrorKind, StoreError};
use crate::ids::ExternalExecutionId;
use crate::model::{
    AttemptErrorKind, AttemptStatus, ClaimedTask, CostUsd, HarnessCommand, IdempotencyPolicy,
    TaskAttempt, TaskStatus,
};
use crate::ports::ScheduleRetryTransition;
use crate::skill::{
    MAX_MOUNTED_SKILLS, MAX_TOTAL_MOUNTED_SKILL_BYTES, MaterializedSkill, ResolvedSkillRef,
    materialize_snapshot_entry, select_task_skills,
};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use factory_dsl::{TaskState, WorkflowDef};
use std::sync::Arc;
use std::time::Duration;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

/// Executes a DSL `Task` state inside the isolated harness under a renewable lease.
// Cohesive attempt lifecycle (record start, run harness, apply outcome); splitting would fragment lease/outcome ordering.
#[allow(clippy::too_many_lines)]
pub(super) async fn execute_dsl_task_state(
    deps: &WorkerDeps,
    claimed: &ClaimedTask,
    workflow: &WorkflowDef,
    task_state: &TaskState,
    cancel: CancellationToken,
) -> Result<(), StoreError> {
    let run_id = claimed.run.id;
    let task_id = claimed.task.id;
    let state_name = &claimed.task.state_name;
    let started_at = deps.clock.now();
    // Fresh per execution: `visit_index` is constant across retries/reclaims,
    // and `attempt_number` is only known after `record_attempt_started`,
    // so neither can build a collision-free ID here. Persist the fresh ID
    // via `record_attempt_started` and reuse it for the harness request.
    let external_id = ExternalExecutionId::fresh();
    let attempt = match deps
        .store
        .record_attempt_started(
            task_id,
            &claimed.lease_owner,
            claimed.lease_epoch,
            &external_id,
            started_at,
        )
        .await
    {
        Ok(attempt) => attempt,
        Err(StoreError::BudgetExceeded { reason }) => {
            warn!(
                run_id = %run_id,
                task_id = %task_id,
                reason = %reason,
                "run budget exceeded on attempt start"
            );
            return Ok(());
        }
        Err(err) => return Err(err),
    };

    // Heartbeater starts NOW, before any pre-flight I/O (artifact loads,
    // credential loads, STS), so a slow pre-flight cannot outlive the
    // lease and the task be reclaimed while still preparing.
    let exec_cancel = cancel.child_token();
    let heartbeater = LeaseHeartbeater::spawn(
        Arc::clone(&deps.store),
        Arc::clone(&deps.clock),
        claimed,
        deps.config.lease_ttl,
        exec_cancel.clone(),
    );
    let step_timeout = effective_step_timeout(claimed, deps.config.step_timeout, deps.clock.now());
    if step_timeout.is_zero() {
        match deps
            .store
            .record_attempt_finished(
                attempt.id,
                claimed.task.id,
                &claimed.lease_owner,
                claimed.lease_epoch,
                AttemptStatus::Failed,
                None,
                None,
                Some(AttemptErrorKind::BudgetExceeded),
                None,
                deps.clock.now(),
            )
            .await
        {
            Ok(()) => {}
            Err(StoreError::StaleLease { .. }) => {
                let _ = heartbeater.stop_and_check_lost().await;
                return Ok(());
            }
            Err(err) => return Err(err),
        }
        if heartbeater.stop_and_check_lost().await {
            warn!(
                run_id = %run_id,
                task_id = %task_id,
                "lease lost during budget check; aborting commit"
            );
            return Ok(());
        }
        return fail_claimed(
            deps.store.as_ref(),
            claimed,
            TaskStatus::Failed,
            AttemptErrorKind::BudgetExceeded.as_db_str(),
            "no remaining wall-clock or active-seconds budget for task execution".to_owned(),
            CostUsd::ZERO,
            0,
            deps.clock.now(),
            Vec::new(),
        )
        .await;
    }

    let req = match dsl_exec::build_task_harness_request(
        step_timeout,
        deps.store.as_ref(),
        deps.artifacts.as_ref(),
        claimed,
        workflow.default_max_output_bytes,
        task_state,
        &external_id,
    )
    .await
    {
        Ok(req) => req,
        Err(err) => {
            if matches!(err, StoreError::StaleLease { .. }) {
                // Lease already lost: abort without failing the task; the
                // new owner owns the attempt row.
                let _ = heartbeater.stop_and_check_lost().await;
                return Ok(());
            }
            let is_transient = matches!(err, StoreError::Backend { .. });
            let (error_kind, message) = if let StoreError::BudgetExceeded { reason } = &err {
                (AttemptErrorKind::BudgetExceeded, reason.clone())
            } else {
                (AttemptErrorKind::PrepareFailed, err.to_string())
            };
            match deps
                .store
                .record_attempt_finished(
                    attempt.id,
                    claimed.task.id,
                    &claimed.lease_owner,
                    claimed.lease_epoch,
                    AttemptStatus::Failed,
                    None,
                    None,
                    Some(error_kind),
                    None,
                    deps.clock.now(),
                )
                .await
            {
                Ok(()) => {}
                Err(StoreError::StaleLease { .. }) => {
                    let _ = heartbeater.stop_and_check_lost().await;
                    return Ok(());
                }
                Err(err) => return Err(err),
            }
            if heartbeater.stop_and_check_lost().await {
                warn!(
                    run_id = %run_id,
                    task_id = %task_id,
                    "lease lost during pre-flight; aborting commit"
                );
                return Ok(());
            }
            if is_transient {
                // Transient pre-flight failure: propagate so the task is
                // retried via reclaim, never permanently failed.
                return Err(err);
            }
            return fail_claimed(
                deps.store.as_ref(),
                claimed,
                TaskStatus::Failed,
                error_kind.as_db_str(),
                message,
                CostUsd::ZERO,
                0,
                deps.clock.now(),
                Vec::new(),
            )
            .await;
        }
    };

    // Tenant LLM credentials resolve at task start (issue #52 Phase 2):
    // load bound rows, decrypt into the request, clamp the omp budget to
    // the smallest in-scope remaining spend ceiling. Failures land in the
    // harness-error path (retryable transient vs non-retryable decrypt /
    // config errors); the heartbeater is already running at this point.
    let mut req = req;
    // Fail closed (issue #83): an OmpYolo task on a worker without LLM
    // execution deps must never fall through to deployment-global env
    // keys — especially when it pins `llm_provider_ref`. `build_worker`
    // always wires execution deps now; this is the defence in depth for
    // any other construction path.
    let credential_error = match (&deps.llm, &req.command) {
        (
            Some(llm),
            HarnessCommand::OmpYolo {
                model,
                llm_provider_ref,
                ..
            },
        ) => {
            match super::llm_credentials::resolve_task_credentials(
                llm,
                claimed,
                Some(model),
                llm_provider_ref.as_deref(),
                deps.clock.now(),
            )
            .await
            {
                Ok((offers, clamp)) => {
                    if llm_provider_ref.is_some() && offers.is_empty() {
                        Some(HarnessError::new(HarnessErrorKind::LaunchFailed {
                            message: format!(
                                "pinned llm_provider_ref `{}` could not be resolved to a usable tenant connection; refusing to bill deployment-global env keys",
                                llm_provider_ref.as_deref().unwrap_or_default()
                            ),
                            retryable: false,
                        }))
                    } else {
                        req.llm_credentials = offers;
                        if let (Some(clamp), HarnessCommand::OmpYolo { max_cost_usd, .. }) =
                            (clamp, &mut req.command)
                        {
                            *max_cost_usd = (*max_cost_usd).min(clamp);
                        }
                        None
                    }
                }
                Err(herr) => Some(herr),
            }
        }
        // Only pinned tasks fail closed here: unpinned tasks may
        // legitimately run on explicitly-trusted deployment-global env
        // keys (`FACTORY_GLOBAL_LLM_PROVIDERS_TRUSTED=true`), which is
        // the harness's env-fill path, not a silent fallback.
        (None, HarnessCommand::OmpYolo {
            llm_provider_ref: Some(_),
            ..
        }) => Some(HarnessError::new(HarnessErrorKind::LaunchFailed {
            message: "task pins llm_provider_ref but this worker has no LLM execution deps (no decryption ring / provider store); refusing to bill deployment-global env keys"
                .to_owned(),
            retryable: false,
        })),
        _ => None,
    };

    info!(
        run_id = %run_id,
        task_id = %task_id,
        state = %state_name,
        external_id = %external_id,
        "executing task in isolated harness"
    );

    let deadline = Instant::now() + step_timeout;

    let effective_command = EffectiveCommand::from_harness_command(&req.command);

    // Resolve tenant skills from the run's creation-time snapshot and
    // record the audit refs before launching; failures funnel through
    // the same harness-error channel as `credential_error` so a started
    // attempt is never abandoned on error.
    let preflight_error = match credential_error {
        Some(herr) => Some(herr),
        None => match resolve_and_record_task_skills(deps, claimed, &attempt, &mut req).await {
            Some(herr) => Some(herr),
            None => super::mcp_credentials::resolve_and_record_task_mcp_servers(
                deps, claimed, &attempt, &mut req, step_timeout,
            )
            .await,
        },
    };

    let outcome_res = match preflight_error {
        Some(herr) => Err(herr),
        None => deps.harness.execute(req, deadline, exec_cancel).await,
    };
    if heartbeater.stop_and_check_lost().await {
        warn!(
            run_id = %run_id,
            task_id = %task_id,
            "lease lost during execution; aborting commit"
        );
        return Ok(());
    }

    let finished_at = deps.clock.now();
    // Round up so sub-second executions still consume active time; the
    // wall clock may run slightly backwards on skew, so clamp at zero.
    let elapsed = finished_at - started_at;
    let whole_secs = elapsed.num_seconds().max(0);
    let active_delta =
        u64::try_from(whole_secs + i64::from(elapsed > ChronoDuration::seconds(whole_secs)))
            .unwrap_or(0);

    match outcome_res {
        Ok(outcome) => {
            deps.store
                .record_attempt_finished(
                    attempt.id,
                    claimed.task.id,
                    &claimed.lease_owner,
                    claimed.lease_epoch,
                    AttemptStatus::Completed,
                    Some(outcome.exit_code),
                    outcome.cost_usd,
                    None,
                    outcome.llm_provider_id,
                    finished_at,
                )
                .await?;
            handle_task_outcome(
                deps,
                claimed,
                OutcomeContext {
                    workflow,
                    task_state,
                    attempt_number: attempt.attempt_number,
                    active_delta,
                    now: finished_at,
                    effective_command,
                },
                outcome,
            )
            .await
        }
        Err(herr) => {
            handle_harness_error(
                deps,
                claimed,
                OutcomeContext {
                    workflow,
                    task_state,
                    attempt_number: attempt.attempt_number,
                    active_delta,
                    now: finished_at,
                    effective_command,
                },
                &attempt,
                herr,
                cancel.is_cancelled(),
            )
            .await
        }
    }
}

fn skill_launch_err(message: impl Into<String>) -> HarnessError {
    HarnessError::new(HarnessErrorKind::LaunchFailed {
        message: message.into(),
        retryable: false,
    })
}

/// Resolves skills for an `OmpYolo` task from the run's creation-time
/// snapshot, enforces mount caps, materializes canonical `SKILL.md`
/// documents, and records the resolved audit refs on the attempt. Only
/// `OmpYolo` tasks mount skills; every failure is a non-retryable
/// launch failure (missing skills/config cannot fix themselves).
async fn resolve_and_record_task_skills(
    deps: &WorkerDeps,
    claimed: &ClaimedTask,
    attempt: &TaskAttempt,
    req: &mut crate::model::HarnessRequest,
) -> Option<HarnessError> {
    let HarnessCommand::OmpYolo { skills, .. } = &req.command else {
        return None;
    };
    let requested = skills.clone();

    let resolved: Vec<MaterializedSkill> = match &requested {
        // Explicit opt-out mounts nothing even without a skill store.
        Some(list) if list.is_empty() => Vec::new(),
        Some(list) => {
            let Some(store) = &deps.skills else {
                return Some(skill_launch_err(format!(
                    "task requested skills [{}] but worker has no skill store configured",
                    list.join(", ")
                )));
            };
            let snapshot = match store
                .load_run_skills(claimed.tenant_id, claimed.run.id)
                .await
            {
                Ok(rows) => rows,
                Err(err) => {
                    return Some(skill_launch_err(format!(
                        "failed to load run skill snapshot: {err}"
                    )));
                }
            };
            let entries = match select_task_skills(Some(list), &snapshot) {
                Ok(entries) => entries,
                Err(err) => return Some(skill_launch_err(err.to_string())),
            };
            let mut materialized = Vec::with_capacity(entries.len());
            for entry in &entries {
                match materialize_snapshot_entry(entry) {
                    Ok(skill) => materialized.push(skill),
                    Err(err) => return Some(skill_launch_err(err.to_string())),
                }
            }
            materialized
        }
        None => match &deps.skills {
            Some(store) => match store
                .load_run_skills(claimed.tenant_id, claimed.run.id)
                .await
            {
                Ok(rows) => {
                    let mut materialized = Vec::with_capacity(rows.len());
                    for entry in &rows {
                        match materialize_snapshot_entry(entry) {
                            Ok(skill) => materialized.push(skill),
                            Err(err) => return Some(skill_launch_err(err.to_string())),
                        }
                    }
                    materialized
                }
                Err(err) => {
                    return Some(skill_launch_err(format!(
                        "failed to load run skill snapshot: {err}"
                    )));
                }
            },
            None => Vec::new(),
        },
    };

    if resolved.len() > MAX_MOUNTED_SKILLS {
        return Some(skill_launch_err(format!(
            "resolved {} skills exceeds maximum of {MAX_MOUNTED_SKILLS} mounted skills per task",
            resolved.len()
        )));
    }
    let total_bytes: usize = resolved.iter().map(|s| s.skill_md.len()).sum();
    if total_bytes > MAX_TOTAL_MOUNTED_SKILL_BYTES {
        return Some(skill_launch_err(format!(
            "resolved skills total {total_bytes} bytes exceeds maximum of {MAX_TOTAL_MOUNTED_SKILL_BYTES} bytes per task"
        )));
    }

    let refs: Vec<ResolvedSkillRef> = resolved.iter().map(ResolvedSkillRef::from).collect();
    // An empty resolution is the column default (`'[]'`); recording it
    // would only add a fenced write (and break stub stores) for no audit gain.
    if !refs.is_empty()
        && let Err(err) = deps
            .store
            .record_attempt_skills(
                attempt.id,
                claimed.task.id,
                &claimed.lease_owner,
                claimed.lease_epoch,
                &refs,
            )
            .await
    {
        return Some(skill_launch_err(format!(
            "failed to record resolved attempt skills: {err}"
        )));
    }

    req.skills = resolved;
    None
}

/// Clamps the configured step timeout to the remaining wall-clock and
/// active-seconds budgets so one task cannot overshoot its run by up to
/// the full step timeout.
fn effective_step_timeout(
    claimed: &ClaimedTask,
    configured: Duration,
    now: DateTime<Utc>,
) -> Duration {
    let wall_ms = claimed
        .run
        .wall_clock_deadline_at
        .signed_duration_since(now)
        .num_milliseconds()
        .max(0);
    let wall = Duration::from_millis(u64::try_from(wall_ms).unwrap_or(u64::MAX));
    let active = Duration::from_secs(
        claimed
            .run
            .limits
            .max_active_seconds()
            .saturating_sub(claimed.run.active_seconds),
    );
    configured.min(wall).min(active)
}

async fn handle_harness_error(
    deps: &WorkerDeps,
    claimed: &ClaimedTask,
    ctx: OutcomeContext<'_>,
    attempt: &TaskAttempt,
    herr: HarnessError,
    shutdown_cancelled: bool,
) -> Result<(), StoreError> {
    let run_id = claimed.run.id;
    let task_id = claimed.task.id;
    let finished_at: DateTime<Utc> = ctx.now;

    warn!(
        run_id = %run_id,
        task_id = %task_id,
        attempt = attempt.attempt_number,
        error = %herr,
        "harness execution failed"
    );
    // Carry proxy-observed spend (Timeout/Cancelled) into the attempt row
    // and every run-level debit below: failed attempts are not free.
    let observed_cost = herr.observed_cost_usd();
    let shutdown_cancelled = shutdown_cancelled && matches!(herr.kind, HarnessErrorKind::Cancelled);
    deps.store
        .record_attempt_finished(
            attempt.id,
            claimed.task.id,
            &claimed.lease_owner,
            claimed.lease_epoch,
            if shutdown_cancelled {
                AttemptStatus::Cancelled
            } else {
                AttemptStatus::Failed
            },
            None,
            observed_cost,
            Some(AttemptErrorKind::HarnessError),
            None,
            finished_at,
        )
        .await?;

    if shutdown_cancelled
        && handle_shutdown_cancellation(
            deps,
            claimed,
            &ctx,
            attempt,
            observed_cost,
            herr.observed_llm_debits().to_vec(),
            finished_at,
        )
        .await?
    {
        return Ok(());
    }

    let retry_policy = herr.is_retryable().then(|| {
        dsl_exec::matching_retry_policy(&ctx.task_state.retry, "HarnessError")
            .unwrap_or_else(|| deps.config.retry_policy.clone())
    });
    let safe_to_repeat = claimed.task.idempotency_policy == IdempotencyPolicy::SafeToRepeat;
    let terminal_status = match claimed.task.idempotency_policy {
        IdempotencyPolicy::SafeToRepeat => TaskStatus::Failed,
        IdempotencyPolicy::RequiresReconciliation => TaskStatus::OutcomeUnknown,
    };
    let evidence = ctx.effective_command.as_ref().map(|cmd| FailureEvidence {
        exit_code: None,
        stdout: "",
        stderr: "",
        command: Some(cmd),
    });
    route_task_failure(
        deps,
        claimed,
        &ctx,
        TaskFailure {
            error_code: "HarnessError",
            message: herr.to_string(),
            cost_delta_usd: observed_cost.unwrap_or(CostUsd::ZERO),
            llm_debits: herr.observed_llm_debits().to_vec(),
            retry_policy,
            allow_catch: safe_to_repeat,
            terminal_status,
            evidence,
        },
    )
    .await
}

/// Worker shutdown cancelled this execution: that is not a task failure.
/// Requeue `SafeToRepeat` tasks for immediate reclaim (debiting observed spend)
/// and mark `RequiresReconciliation` tasks `OutcomeUnknown`; the run itself is
/// untouched. Returns `Ok(true)` if the cancellation was handled.
async fn handle_shutdown_cancellation(
    deps: &WorkerDeps,
    claimed: &ClaimedTask,
    ctx: &OutcomeContext<'_>,
    attempt: &TaskAttempt,
    observed_cost: Option<CostUsd>,
    observed_debits: Vec<(uuid::Uuid, CostUsd)>,
    finished_at: DateTime<Utc>,
) -> Result<bool, StoreError> {
    info!(
        run_id = %claimed.run.id,
        task_id = %claimed.task.id,
        attempt = attempt.attempt_number,
        "worker shutdown cancelled task; requeueing for reclaim instead of failing it"
    );
    if claimed.task.idempotency_policy == IdempotencyPolicy::SafeToRepeat
        && finished_at < claimed.run.wall_clock_deadline_at
    {
        deps.store
            .schedule_retry_fenced(
                ScheduleRetryTransition {
                    fence: claimed_fence(claimed),
                    next_run_at: finished_at,
                    error_code: "WorkerShutdown".to_owned(),
                    message: "worker shut down mid-task; requeued for reclaim".to_owned(),
                    cost_delta_usd: observed_cost.unwrap_or(CostUsd::ZERO),
                    active_seconds_delta: ctx.active_delta,
                    llm_debits: observed_debits.clone(),
                },
                finished_at,
            )
            .await?;
        return Ok(true);
    }
    if claimed.task.idempotency_policy == IdempotencyPolicy::RequiresReconciliation {
        fail_claimed(
            deps.store.as_ref(),
            claimed,
            TaskStatus::OutcomeUnknown,
            "WorkerShutdown",
            "worker shut down mid-task; outcome unknown".to_owned(),
            observed_cost.unwrap_or(CostUsd::ZERO),
            ctx.active_delta,
            finished_at,
            observed_debits,
        )
        .await?;
        return Ok(true);
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ids::{AttemptId, LeaseEpoch, TaskId};
    use crate::model::{NetworkAccess, OutputByteLimit, WorkspaceMode};
    use crate::ports::{HarnessRunner, SkillStore};
    use crate::skill::{Skill, SkillId, SkillSnapshotEntry};
    use crate::test_support::{FixedClock, StubArtifacts, StubRunStore, test_claimed_task};
    use crate::worker::WorkerConfig;
    use async_trait::async_trait;
    use chrono::Utc;
    use std::sync::Mutex;

    struct RecordingStore {
        recorded: Mutex<Vec<Vec<ResolvedSkillRef>>>,
    }

    #[async_trait]
    impl StubRunStore for RecordingStore {
        async fn record_attempt_skills(
            &self,
            _: AttemptId,
            _: TaskId,
            _: &crate::ids::WorkerId,
            _: LeaseEpoch,
            skills: &[ResolvedSkillRef],
        ) -> Result<(), StoreError> {
            self.recorded.lock().unwrap().push(skills.to_vec());
            Ok(())
        }
    }

    struct FakeSkillStore {
        snapshot: Vec<SkillSnapshotEntry>,
    }

    #[async_trait]
    impl SkillStore for FakeSkillStore {
        async fn create_skill(
            &self,
            _: &crate::identity::AuthContext,
            _: &crate::skill::CreateSkillRequest,
            _: DateTime<Utc>,
        ) -> Result<Skill, StoreError> {
            unimplemented!()
        }
        async fn patch_skill(
            &self,
            _: &crate::identity::AuthContext,
            _: SkillId,
            _: &crate::skill::PatchSkillRequest,
            _: DateTime<Utc>,
        ) -> Result<Skill, StoreError> {
            unimplemented!()
        }
        async fn delete_skill(
            &self,
            _: &crate::identity::AuthContext,
            _: SkillId,
            _: DateTime<Utc>,
        ) -> Result<(), StoreError> {
            unimplemented!()
        }
        async fn get_skill(
            &self,
            _: &crate::identity::AuthContext,
            _: SkillId,
        ) -> Result<Skill, StoreError> {
            unimplemented!()
        }
        async fn list_skills(
            &self,
            _: &crate::identity::AuthContext,
            _: u32,
        ) -> Result<Vec<Skill>, StoreError> {
            unimplemented!()
        }
        async fn load_run_skills(
            &self,
            _: uuid::Uuid,
            _: crate::ids::RunId,
        ) -> Result<Vec<SkillSnapshotEntry>, StoreError> {
            Ok(self.snapshot.clone())
        }
    }

    struct StubHarness;
    #[async_trait]
    impl HarnessRunner for StubHarness {
        async fn execute(
            &self,
            _: crate::model::HarnessRequest,
            _: Instant,
            _: CancellationToken,
        ) -> Result<crate::model::TaskOutcome, HarnessError> {
            unimplemented!()
        }
    }

    fn snapshot_entry(name: &str) -> SkillSnapshotEntry {
        SkillSnapshotEntry {
            skill_id: SkillId::new(),
            blob_id: uuid::Uuid::new_v4(),
            name: name.to_owned(),
            description: "demo".to_owned(),
            body: format!("# {name}\n"),
        }
    }

    fn omp_request(skills: Option<Vec<String>>) -> crate::model::HarnessRequest {
        crate::model::HarnessRequest {
            run_id: crate::ids::RunId::new(),
            task_id: TaskId::new(),
            external_id: ExternalExecutionId::fresh(),
            repo_url: "https://example.com/repo.git".to_owned(),
            input_commit_or_ref: "abc1234".to_owned(),
            workspace_mode: WorkspaceMode::ReadOnly,
            network_access: NetworkAccess::Disabled,
            command: HarnessCommand::OmpYolo {
                prompt: "hi".to_owned(),
                model: "anthropic/claude-sonnet-4-5".to_owned(),
                llm_provider_ref: None,
                mcp_servers: Vec::new(),
                skills,
                max_cost_usd: CostUsd::from_usd_whole(5),
                max_time: Duration::from_secs(60),
                output_schema: None,
                max_output_bytes: OutputByteLimit::try_new(1024).unwrap(),
            },
            input_files: Vec::new(),
            expected_output_artifacts: Vec::new(),
            publish_revision_ref: None,
            change_request: None,
            llm_credentials: Vec::new(),
            mcp_servers: Vec::new(),
            skills: Vec::new(),
        }
    }

    fn test_deps(
        store: Arc<RecordingStore>,
        skills: Option<Arc<dyn SkillStore>>,
    ) -> (WorkerDeps, ClaimedTask, TaskAttempt) {
        let now = Utc::now();
        let claimed = test_claimed_task(now);
        let attempt = TaskAttempt {
            id: AttemptId::new(),
            task_id: claimed.task.id,
            attempt_number: 1,
            external_execution_id: ExternalExecutionId::fresh(),
            status: crate::model::AttemptStatus::Running,
            exit_code: None,
            cost_usd: None,
            error_kind: None,
            started_at: now,
            finished_at: None,
        };
        let deps = WorkerDeps {
            config: WorkerConfig::default_for(claimed.lease_owner.clone()),
            store,
            artifacts: Arc::new(StubArtifacts),
            harness: Arc::new(StubHarness),
            clock: Arc::new(FixedClock(now)),
            llm: None,
            mcp: None,
            skills,
        };
        (deps, claimed, attempt)
    }

    #[tokio::test]
    async fn explicit_skills_resolve_materialize_and_record() {
        let store = Arc::new(RecordingStore {
            recorded: Mutex::new(Vec::new()),
        });
        let skill_store: Arc<dyn SkillStore> = Arc::new(FakeSkillStore {
            snapshot: vec![snapshot_entry("alpha"), snapshot_entry("beta")],
        });
        let (deps, claimed, attempt) = test_deps(store.clone(), Some(skill_store));
        let mut req = omp_request(Some(vec!["beta".to_owned()]));
        let err = resolve_and_record_task_skills(&deps, &claimed, &attempt, &mut req).await;
        assert!(err.is_none());
        assert_eq!(req.skills.len(), 1);
        assert_eq!(req.skills[0].name, "beta");
        assert!(req.skills[0].skill_md.contains("name: beta"));
        let recorded = store.recorded.lock().unwrap();
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0][0].name, "beta");
        assert_eq!(
            recorded[0][0].sha256,
            crate::ids::Sha256Hex::digest_bytes(req.skills[0].skill_md.as_bytes())
        );
    }

    #[tokio::test]
    async fn missing_snapshot_skill_fails_closed_without_recording() {
        let store = Arc::new(RecordingStore {
            recorded: Mutex::new(Vec::new()),
        });
        let skill_store: Arc<dyn SkillStore> = Arc::new(FakeSkillStore {
            snapshot: vec![snapshot_entry("alpha")],
        });
        let (deps, claimed, attempt) = test_deps(store.clone(), Some(skill_store));
        let mut req = omp_request(Some(vec!["nope".to_owned()]));
        let err = resolve_and_record_task_skills(&deps, &claimed, &attempt, &mut req)
            .await
            .expect("missing skill must fail");
        assert!(err.to_string().contains("nope"), "{err}");
        assert!(matches!(req.skills.as_slice(), []));
        assert!(store.recorded.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn explicit_opt_out_needs_no_skill_store() {
        let store = Arc::new(RecordingStore {
            recorded: Mutex::new(Vec::new()),
        });
        let (deps, claimed, attempt) = test_deps(store, None);
        let mut req = omp_request(Some(Vec::new()));
        let err = resolve_and_record_task_skills(&deps, &claimed, &attempt, &mut req).await;
        assert!(err.is_none());
        assert!(matches!(req.skills.as_slice(), []));
    }

    #[tokio::test]
    async fn omitted_skills_mount_whole_snapshot() {
        let store = Arc::new(RecordingStore {
            recorded: Mutex::new(Vec::new()),
        });
        let skill_store: Arc<dyn SkillStore> = Arc::new(FakeSkillStore {
            snapshot: vec![snapshot_entry("alpha"), snapshot_entry("beta")],
        });
        let (deps, claimed, attempt) = test_deps(store.clone(), Some(skill_store));
        let mut req = omp_request(None);
        let err = resolve_and_record_task_skills(&deps, &claimed, &attempt, &mut req).await;
        assert!(err.is_none());
        assert_eq!(req.skills.len(), 2);
        assert_eq!(store.recorded.lock().unwrap()[0].len(), 2);
    }

    #[test]
    fn step_timeout_clamps_to_remaining_budgets() {
        let now = Utc::now();
        let mut claimed = test_claimed_task(now);
        // 900s configured, 60s wall remaining, 3600s active remaining.
        claimed.run.wall_clock_deadline_at = now + ChronoDuration::seconds(60);
        claimed.run.limits = crate::model::RunLimits::new(
            50,
            10,
            3,
            crate::model::CostUsd::from_usd_whole(25),
            3600,
            172_800,
        )
        .unwrap();
        claimed.run.active_seconds = 0;
        assert_eq!(
            effective_step_timeout(&claimed, Duration::from_secs(900), now),
            Duration::from_secs(60)
        );
        // Active-seconds remaining (10s) is tighter than wall (60s).
        claimed.run.active_seconds = 3590;
        assert_eq!(
            effective_step_timeout(&claimed, Duration::from_secs(900), now),
            Duration::from_secs(10)
        );
        // Configured wins when budgets are ample.
        claimed.run.active_seconds = 0;
        claimed.run.wall_clock_deadline_at = now + ChronoDuration::hours(4);
        assert_eq!(
            effective_step_timeout(&claimed, Duration::from_secs(900), now),
            Duration::from_secs(900)
        );
        // Past the wall deadline clamps to zero.
        claimed.run.wall_clock_deadline_at = now - ChronoDuration::seconds(1);
        assert_eq!(
            effective_step_timeout(&claimed, Duration::from_secs(900), now),
            Duration::ZERO
        );
        // Active budget exhausted clamps to zero.
        claimed.run.wall_clock_deadline_at = now + ChronoDuration::hours(4);
        claimed.run.active_seconds = 3600;
        assert_eq!(
            effective_step_timeout(&claimed, Duration::from_secs(900), now),
            Duration::ZERO
        );
    }
}
