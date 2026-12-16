use crate::error::{DomainError, StoreError};
use crate::ids::{
    ExternalExecutionId, RelativeArtifactPath, StateName, WorkerId,
};
use crate::model::{
    ApprovalBinding, ClaimedTask, HarnessCommand, HarnessRequest, IdempotencyPolicy,
    NetworkAccess, RetryPolicy, RunStatus, StepKind, TaskOutcome, TaskStatus, WorkspaceMode,
};
use crate::ports::{
    ArtifactStore, Clock, CompleteTaskTransition, FailTaskTransition, HarnessRunner,
    NewWorkspaceRevision, NextRunAction, RunStore, ScheduleRetryTransition, SweepReport,
};
use chrono::{Duration as ChronoDuration, Utc};
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tracing::{error, info, warn};

/// Configuration for a task worker replica.
#[derive(Debug, Clone)]
pub struct WorkerConfig {
    pub worker_id: WorkerId,
    pub max_concurrent_tasks: NonZeroUsize,
    pub poll_interval: Duration,
    pub sweep_interval: Duration,
    pub lease_ttl: Duration,
    pub step_timeout: Duration,
    pub approval_timeout: Duration,
    pub retry_policy: RetryPolicy,
}

impl WorkerConfig {
    #[must_use]
    pub fn default_for(worker_id: WorkerId) -> Self {
        Self {
            worker_id,
            max_concurrent_tasks: NonZeroUsize::new(4).unwrap_or(NonZeroUsize::MIN),
            poll_interval: Duration::from_millis(500),
            sweep_interval: Duration::from_secs(5),
            lease_ttl: Duration::from_secs(60),
            step_timeout: Duration::from_secs(900),
            approval_timeout: Duration::from_secs(86_400),
            retry_policy: RetryPolicy::default(),
        }
    }
}

/// Active-active task-claiming worker loop.
pub struct Worker {
    config: WorkerConfig,
    store: Arc<dyn RunStore>,
    artifacts: Arc<dyn ArtifactStore>,
    harness: Arc<dyn HarnessRunner>,
    clock: Arc<dyn Clock>,
}

impl Worker {
    #[must_use]
    pub fn new(
        config: WorkerConfig,
        store: Arc<dyn RunStore>,
        artifacts: Arc<dyn ArtifactStore>,
        harness: Arc<dyn HarnessRunner>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            config,
            store,
            artifacts,
            harness,
            clock,
        }
    }

    /// Runs the polling & execution loop until `cancel` is triggered, then drains in-flight tasks.
    pub async fn run_until_cancelled(&self, cancel: CancellationToken) -> Result<(), StoreError> {
        let semaphore = Arc::new(Semaphore::new(self.config.max_concurrent_tasks.get()));
        let mut join_set: JoinSet<Result<(), StoreError>> = JoinSet::new();
        let mut last_sweep = Instant::now() - self.config.sweep_interval;

        loop {
            // Reap any completed tasks without blocking the loop.
            while let Some(joined) = join_set.try_join_next() {
                handle_join_result(joined)?;
            }

            if last_sweep.elapsed() >= self.config.sweep_interval {
                if let Err(err) = self.sweep_once().await {
                    warn!(error = %err, "maintenance sweep failed");
                }
                last_sweep = Instant::now();
            }

            // Acquire a concurrency permit *before* claiming/spawning so queued tasks stay bounded.
            let permit = tokio::select! {
                () = cancel.cancelled() => break,
                res = Arc::clone(&semaphore).acquire_owned() => match res {
                    Ok(p) => p,
                    Err(_) => break,
                }
            };

            let now = self.clock.now();
            match self
                .store
                .claim_next_task(&self.config.worker_id, self.config.lease_ttl, now)
                .await?
            {
                Some(claimed) => {
                    let store = Arc::clone(&self.store);
                    let artifacts = Arc::clone(&self.artifacts);
                    let harness = Arc::clone(&self.harness);
                    let clock = Arc::clone(&self.clock);
                    let config = self.config.clone();
                    let task_cancel = cancel.child_token();

                    join_set.spawn(async move {
                        let _permit = permit;
                        execute_claimed_task(
                            &config,
                            store,
                            artifacts.as_ref(),
                            harness.as_ref(),
                            clock,
                            claimed,
                            task_cancel,
                        )
                        .await
                    });
                }
                None => {
                    drop(permit);
                    tokio::select! {
                        () = cancel.cancelled() => break,
                        () = tokio::time::sleep(self.config.poll_interval) => {}
                    }
                }
            }
        }

        // Drain all in-flight tasks cleanly; propagate panics via JoinError.
        while let Some(joined) = join_set.join_next().await {
            handle_join_result(joined)?;
        }
        Ok(())
    }

    /// Runs a single lock-free maintenance sweep (reclaim expired leases, promote retries, expire approvals/runs).
    pub async fn sweep_once(&self) -> Result<SweepReport, StoreError> {
        self.store.sweep_maintenance(self.clock.now(), 50).await
    }

    /// Claims and executes at most one ready task (useful in tests and single-shot CLI runs).
    pub async fn step_once(&self, cancel: CancellationToken) -> Result<bool, StoreError> {
        let now = self.clock.now();
        let Some(claimed) = self
            .store
            .claim_next_task(&self.config.worker_id, self.config.lease_ttl, now)
            .await?
        else {
            return Ok(false);
        };

        execute_claimed_task(
            &self.config,
            Arc::clone(&self.store),
            self.artifacts.as_ref(),
            self.harness.as_ref(),
            Arc::clone(&self.clock),
            claimed,
            cancel,
        )
        .await?;
        Ok(true)
    }
}

fn handle_join_result(
    joined: Result<Result<(), StoreError>, tokio::task::JoinError>,
) -> Result<(), StoreError> {
    match joined {
        Ok(Ok(())) => Ok(()),
        Ok(Err(err)) => {
            error!(error = %err, "worker task returned store error");
            Ok(())
        }
        Err(join_err) => Err(StoreError::Backend {
            message: format!("worker task panicked or was aborted: {join_err}"),
            source: Some(Box::new(join_err)),
        }),
    }
}

async fn execute_claimed_task(
    config: &WorkerConfig,
    store: Arc<dyn RunStore>,
    artifacts: &dyn ArtifactStore,
    harness: &dyn HarnessRunner,
    clock: Arc<dyn Clock>,
    claimed: ClaimedTask,
    cancel: CancellationToken,
) -> Result<(), StoreError> {
    let run_id = claimed.run.id;
    let task_id = claimed.task.id;
    let state_name = claimed.task.state_name.clone();
    let step_kind = match StepKind::from_state_name(state_name.as_str()) {
        Some(kind) => kind,
        None => {
            store
                .fail_task_fenced(
                    FailTaskTransition {
                        run_id,
                        task_id,
                        lease_owner: claimed.lease_owner.clone(),
                        lease_epoch: claimed.lease_epoch,
                        task_status: TaskStatus::Failed,
                        error_code: "UnknownState".to_owned(),
                        message: format!("unsupported state `{state_name}`"),
                    },
                    clock.now(),
                )
                .await?;
            return Ok(());
        }
    };

    // Enforce transition budget before executing.
    if claimed.run.transitions_count >= claimed.run.limits.max_transitions {
        store
            .fail_task_fenced(
                FailTaskTransition {
                    run_id,
                    task_id,
                    lease_owner: claimed.lease_owner.clone(),
                    lease_epoch: claimed.lease_epoch,
                    task_status: TaskStatus::Failed,
                    error_code: "BudgetExceeded".to_owned(),
                    message: "max_transitions exceeded".to_owned(),
                },
                clock.now(),
            )
            .await?;
        return Ok(());
    }

    let started_at = clock.now();
    let external_id = ExternalExecutionId::for_attempt(run_id, task_id, claimed.task.visit_index);
    let attempt = store
        .record_attempt_started(
            task_id,
            &claimed.lease_owner,
            claimed.lease_epoch,
            &external_id,
            started_at,
        )
        .await?;

    let req = match build_harness_request(config, artifacts, &claimed, &step_kind, &external_id).await
    {
        Ok(req) => req,
        Err(err) => {
            store
                .record_attempt_finished(
                    attempt.id,
                    "failed",
                    None,
                    None,
                    Some("PrepareFailed"),
                    clock.now(),
                )
                .await?;
            store
                .fail_task_fenced(
                    FailTaskTransition {
                        run_id,
                        task_id,
                        lease_owner: claimed.lease_owner.clone(),
                        lease_epoch: claimed.lease_epoch,
                        task_status: TaskStatus::Failed,
                        error_code: "PrepareFailed".to_owned(),
                        message: err.to_string(),
                    },
                    clock.now(),
                )
                .await?;
            return Ok(());
        }
    };

    info!(
        run_id = %run_id,
        task_id = %task_id,
        state = %state_name,
        external_id = %external_id,
        "executing task in isolated harness"
    );

    let deadline = Instant::now() + config.step_timeout;
    let exec_cancel = cancel.child_token();
    let hb_stop = CancellationToken::new();
    let lease_lost = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let hb_handle = {
        let (store_hb, clock_hb, owner_hb) = (Arc::clone(&store), Arc::clone(&clock), claimed.lease_owner.clone());
        let (stop, exec_c, lost) = (hb_stop.clone(), exec_cancel.clone(), Arc::clone(&lease_lost));
        let (ttl, epoch) = (config.lease_ttl, claimed.lease_epoch);
        let interval = (ttl / 3).max(Duration::from_millis(100));
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    () = stop.cancelled() => break,
                    () = tokio::time::sleep(interval) => match store_hb.renew_lease(task_id, &owner_hb, epoch, ttl, clock_hb.now()).await {
                        Ok(()) => {}
                        Err(StoreError::StaleLease { .. }) => { lost.store(true, std::sync::atomic::Ordering::Release); exec_c.cancel(); break; }
                        Err(err) => warn!(task_id = %task_id, error = %err, "transient lease renewal error"),
                    }
                }
            }
        })
    };

    let outcome_res = harness.execute(req, deadline, exec_cancel).await;
    hb_stop.cancel();
    if let Err(err) = hb_handle.await {
        warn!(task_id = %task_id, error = %err, "lease heartbeater join error");
    }
    if lease_lost.load(std::sync::atomic::Ordering::Acquire) {
        warn!(run_id = %run_id, task_id = %task_id, "lease lost during execution; aborting commit");
        return Ok(());
    }

    let finished_at = clock.now();
    let active_delta = u64::try_from((finished_at - started_at).num_seconds().max(0)).unwrap_or(0);

    match outcome_res {
        Ok(outcome) => {
            store.record_attempt_finished(attempt.id, "completed", Some(outcome.exit_code), outcome.cost_usd, None, finished_at).await?;
            handle_step_outcome(config, store.as_ref(), artifacts, &claimed, &step_kind, outcome, active_delta, finished_at).await
        }
        Err(herr) => {
            warn!(run_id = %run_id, task_id = %task_id, attempt = attempt.attempt_number, error = %herr, "harness execution failed");
            store.record_attempt_finished(attempt.id, "failed", None, None, Some("HarnessError"), finished_at).await?;

            if herr.is_retryable()
                && claimed.task.idempotency_policy == IdempotencyPolicy::SafeToRepeat
                && attempt.attempt_number < config.retry_policy.max_attempts
            {
                let delay_ms = i64::try_from(config.retry_policy.next_delay(attempt.attempt_number).as_millis()).unwrap_or(60_000);
                let next_run_at = finished_at + ChronoDuration::milliseconds(delay_ms);
                if next_run_at < claimed.run.wall_clock_deadline_at {
                    return store.schedule_retry_fenced(ScheduleRetryTransition {
                        run_id, task_id, lease_owner: claimed.lease_owner.clone(), lease_epoch: claimed.lease_epoch,
                        next_run_at, error_code: "HarnessError".to_owned(), message: herr.to_string(),
                    }, finished_at).await;
                }
            }

            let task_status = match claimed.task.idempotency_policy {
                IdempotencyPolicy::SafeToRepeat => TaskStatus::Failed,
                IdempotencyPolicy::RequiresReconciliation => TaskStatus::OutcomeUnknown,
            };
            store.fail_task_fenced(FailTaskTransition {
                run_id, task_id, lease_owner: claimed.lease_owner.clone(), lease_epoch: claimed.lease_epoch,
                task_status, error_code: "HarnessError".to_owned(), message: herr.to_string(),
            }, finished_at).await
        }
    }
}

async fn build_harness_request(
    config: &WorkerConfig,
    artifacts: &dyn ArtifactStore,
    claimed: &ClaimedTask,
    step_kind: &StepKind,
    external_id: &ExternalExecutionId,
) -> Result<HarnessRequest, StoreError> {
    let input_commit_or_ref = claimed
        .input_revision
        .as_ref()
        .map_or_else(|| claimed.run.base_commit_sha.clone(), |r| r.revision_ref.clone());

    let remaining_budget = (claimed.run.limits.max_cost_usd - claimed.run.cost_usd).max(0.01);

    match step_kind {
        StepKind::DraftPlan => {
            let feedback_suffix = claimed
                .task
                .input_json
                .get("approval_feedback")
                .and_then(serde_json::Value::as_str)
                .map(|fb| format!("\n\nReviewer feedback on previous plan:\n{fb}"))
                .unwrap_or_default();

            let prompt = format!(
                "Analyze the repository at /workspace (read-only) and write a clear, actionable \
                 implementation plan to /out/plan.md.\n\nRequest:\n{}{}",
                claimed.run.prompt, feedback_suffix
            );
            Ok(HarnessRequest {
                run_id: claimed.run.id,
                task_id: claimed.task.id,
                external_id: external_id.clone(),
                repo_url: claimed.run.repo_url.clone(),
                input_commit_or_ref,
                workspace_mode: WorkspaceMode::ReadOnly,
                network_access: NetworkAccess::Enabled,
                command: HarnessCommand::OmpYolo {
                    prompt,
                    model: claimed.run.model.clone(),
                    max_cost_usd: remaining_budget,
                    max_time: config.step_timeout,
                    output_schema: None,
                },
                input_files: Vec::new(),
                expected_output_artifacts: vec![RelativeArtifactPath::parse("plan.md")?],
                publish_revision_ref: None,
            })
        }
        StepKind::Implement => {
            let binding_val = claimed
                .task
                .input_json
                .get("binding")
                .cloned()
                .ok_or_else(|| {
                    StoreError::Domain(DomainError::ApprovalBindingMismatch {
                        reason: "missing approval binding on Implement task".to_owned(),
                    })
                })?;
            let binding: ApprovalBinding =
                serde_json::from_value(binding_val).map_err(|e| StoreError::Backend {
                    message: format!("invalid approval binding json: {e}"),
                    source: Some(Box::new(e)),
                })?;

            // Cryptographically verify that repo base commit, workflow hash, and plan artifact match the approval.
            if binding.base_commit_sha != claimed.run.base_commit_sha {
                return Err(StoreError::Domain(DomainError::ApprovalBindingMismatch {
                    reason: "base_commit_sha changed since approval".to_owned(),
                }));
            }
            if binding.workflow_sha256 != claimed.run.workflow_sha256 {
                return Err(StoreError::Domain(DomainError::ApprovalBindingMismatch {
                    reason: "workflow_sha256 changed since approval".to_owned(),
                }));
            }
            let plan_artifact = artifacts.get_artifact(binding.plan_artifact_id).await?;
            if plan_artifact.sha256 != binding.plan_sha256 {
                return Err(StoreError::Domain(DomainError::ApprovalBindingMismatch {
                    reason: "plan artifact sha256 does not match approval binding".to_owned(),
                }));
            }

            let prompt = format!(
                "Implement the approved plan located at /in/plan.md inside /workspace.\n\
                 Original request:\n{}\n\
                 Commit your changes cleanly when finished.",
                claimed.run.prompt
            );
            let candidate_ref = format!(
                "refs/factory/runs/{}/{}",
                claimed.run.id, claimed.task.id
            );

            Ok(HarnessRequest {
                run_id: claimed.run.id,
                task_id: claimed.task.id,
                external_id: external_id.clone(),
                repo_url: claimed.run.repo_url.clone(),
                input_commit_or_ref,
                workspace_mode: WorkspaceMode::WritableWorktree,
                network_access: NetworkAccess::Enabled,
                command: HarnessCommand::OmpYolo {
                    prompt,
                    model: claimed.run.model.clone(),
                    max_cost_usd: remaining_budget,
                    max_time: config.step_timeout,
                    output_schema: None,
                },
                input_files: vec![(
                    RelativeArtifactPath::parse("plan.md")?,
                    plan_artifact.body,
                )],
                expected_output_artifacts: Vec::new(),
                publish_revision_ref: Some(candidate_ref),
            })
        }
        StepKind::Verify => {
            let argv = if claimed.run.verify_command.is_empty() {
                vec!["cargo".to_owned(), "test".to_owned(), "--all-targets".to_owned()]
            } else {
                claimed.run.verify_command.clone()
            };
            Ok(HarnessRequest {
                run_id: claimed.run.id,
                task_id: claimed.task.id,
                external_id: external_id.clone(),
                repo_url: claimed.run.repo_url.clone(),
                input_commit_or_ref,
                workspace_mode: WorkspaceMode::ReadOnly,
                network_access: NetworkAccess::Disabled,
                command: HarnessCommand::Command { argv },
                input_files: Vec::new(),
                expected_output_artifacts: Vec::new(),
                publish_revision_ref: None,
            })
        }
        StepKind::Publish => {
            let publish_branch = format!("refs/heads/factory/{}", claimed.run.id);
            Ok(HarnessRequest {
                run_id: claimed.run.id,
                task_id: claimed.task.id,
                external_id: external_id.clone(),
                repo_url: claimed.run.repo_url.clone(),
                input_commit_or_ref,
                workspace_mode: WorkspaceMode::WritableWorktree,
                network_access: NetworkAccess::Enabled,
                command: HarnessCommand::Command {
                    argv: vec!["git".to_owned(), "status".to_owned(), "--short".to_owned()],
                },
                input_files: Vec::new(),
                expected_output_artifacts: Vec::new(),
                publish_revision_ref: Some(publish_branch),
            })
        }
        StepKind::WaitForApproval => Err(StoreError::InvalidTransition {
            reason: "WaitForApproval is not an executable harness step".to_owned(),
        }),
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_step_outcome(
    config: &WorkerConfig,
    store: &dyn RunStore,
    artifacts: &dyn ArtifactStore,
    claimed: &ClaimedTask,
    step_kind: &StepKind,
    outcome: TaskOutcome,
    active_delta: u64,
    now: chrono::DateTime<Utc>,
) -> Result<(), StoreError> {
    let cost_delta = outcome.cost_usd.unwrap_or(0.0);

    // Non-zero exit codes fail the step cleanly (distinct from infrastructure HarnessError).
    if outcome.exit_code != 0 {
        let error_code = match outcome.exit_code {
            3 => "CostBudgetExceeded",
            4 => "OutputSchemaViolation",
            _ => "NonZeroExitCode",
        };
        store
            .fail_task_fenced(
                FailTaskTransition {
                    run_id: claimed.run.id,
                    task_id: claimed.task.id,
                    lease_owner: claimed.lease_owner.clone(),
                    lease_epoch: claimed.lease_epoch,
                    task_status: TaskStatus::Failed,
                    error_code: error_code.to_owned(),
                    message: format!(
                        "step `{}` exited with code {}: {}",
                        claimed.task.state_name, outcome.exit_code, outcome.stderr
                    ),
                },
                now,
            )
            .await?;
        return Ok(());
    }

    let output_json = serde_json::json!({
        "exit_code": outcome.exit_code,
        "cost_usd": outcome.cost_usd,
        "output_revision_ref": outcome.output_revision_ref,
        "output_commit_sha": outcome.output_commit_sha,
    });

    match step_kind {
        StepKind::DraftPlan => {
            let plan_path = RelativeArtifactPath::parse("plan.md")?;
            let plan_body = outcome
                .collected_artifacts
                .into_iter()
                .find(|(p, _)| p == &plan_path)
                .map(|(_, body)| body)
                .ok_or_else(|| {
                    StoreError::InvalidTransition {
                        reason: "DraftPlan did not produce /out/plan.md".to_owned(),
                    }
                })?;

            let artifact = artifacts
                .put_artifact(
                    claimed.run.id,
                    claimed.task.id,
                    plan_path,
                    "text/markdown",
                    plan_body,
                    now,
                )
                .await?;

            let binding = ApprovalBinding {
                plan_artifact_id: artifact.id,
                plan_sha256: artifact.sha256,
                base_commit_sha: claimed.run.base_commit_sha.clone(),
                workflow_sha256: claimed.run.workflow_sha256.clone(),
            };

            store
                .complete_task_fenced(
                    CompleteTaskTransition {
                        run_id: claimed.run.id,
                        task_id: claimed.task.id,
                        lease_owner: claimed.lease_owner.clone(),
                        lease_epoch: claimed.lease_epoch,
                        output_json,
                        output_revision: None,
                        cost_delta_usd: cost_delta,
                        active_seconds_delta: active_delta,
                        next: NextRunAction::WaitForApproval {
                            binding,
                            prompt: "Review the proposed implementation plan before code generation."
                                .to_owned(),
                            timeout: config.approval_timeout,
                        },
                    },
                    now,
                )
                .await
        }
        StepKind::Implement => {
            let output_revision = outcome.output_revision_ref.map(|rev_ref| NewWorkspaceRevision {
                repo_url: claimed.run.repo_url.clone(),
                base_commit_sha: outcome
                    .output_commit_sha
                    .unwrap_or_else(|| claimed.run.base_commit_sha.clone()),
                revision_ref: rev_ref,
                parent_revision_id: claimed.task.input_revision_id,
            });
            store
                .complete_task_fenced(
                    CompleteTaskTransition {
                        run_id: claimed.run.id,
                        task_id: claimed.task.id,
                        lease_owner: claimed.lease_owner.clone(),
                        lease_epoch: claimed.lease_epoch,
                        output_json,
                        output_revision,
                        cost_delta_usd: cost_delta,
                        active_seconds_delta: active_delta,
                        next: NextRunAction::ScheduleTask {
                            state_name: StateName::parse(StepKind::Verify.as_state_name())?,
                            input_json: serde_json::json!({}),
                            use_output_revision: true,
                        },
                    },
                    now,
                )
                .await
        }
        StepKind::Verify => {
            store
                .complete_task_fenced(
                    CompleteTaskTransition {
                        run_id: claimed.run.id,
                        task_id: claimed.task.id,
                        lease_owner: claimed.lease_owner.clone(),
                        lease_epoch: claimed.lease_epoch,
                        output_json,
                        output_revision: None,
                        cost_delta_usd: cost_delta,
                        active_seconds_delta: active_delta,
                        next: NextRunAction::ScheduleTask {
                            state_name: StateName::parse(StepKind::Publish.as_state_name())?,
                            input_json: serde_json::json!({}),
                            use_output_revision: false,
                        },
                    },
                    now,
                )
                .await
        }
        StepKind::Publish => {
            let output_revision = outcome.output_revision_ref.map(|rev_ref| NewWorkspaceRevision {
                repo_url: claimed.run.repo_url.clone(),
                base_commit_sha: outcome
                    .output_commit_sha
                    .unwrap_or_else(|| claimed.run.base_commit_sha.clone()),
                revision_ref: rev_ref,
                parent_revision_id: claimed.task.input_revision_id,
            });
            store
                .complete_task_fenced(
                    CompleteTaskTransition {
                        run_id: claimed.run.id,
                        task_id: claimed.task.id,
                        lease_owner: claimed.lease_owner.clone(),
                        lease_epoch: claimed.lease_epoch,
                        output_json,
                        output_revision,
                        cost_delta_usd: cost_delta,
                        active_seconds_delta: active_delta,
                        next: NextRunAction::FinishRun {
                            status: RunStatus::Succeeded,
                        },
                    },
                    now,
                )
                .await
        }
        StepKind::WaitForApproval => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::HarnessError;
    use crate::fake_store::FakeStore;
    use crate::ids::IdempotencyKey;
    use crate::model::{
        ApprovalDecision, ApprovalStatus, CreateRunRequest, ExternalExecutionState, RunLimits,
    };
    use async_trait::async_trait;
    use chrono::TimeZone;
    use std::sync::Mutex;

    struct FixedClock(chrono::DateTime<Utc>);
    impl Clock for FixedClock {
        fn now(&self) -> chrono::DateTime<Utc> {
            self.0
        }
    }

    struct StubHarness {
        seen_prompts: Mutex<Vec<String>>,
    }

    impl StubHarness {
        fn new() -> Self {
            Self {
                seen_prompts: Mutex::new(Vec::new()),
            }
        }
    }

    #[async_trait]
    impl HarnessRunner for StubHarness {
        async fn execute(
            &self,
            req: HarnessRequest,
            _deadline: Instant,
            _cancel: CancellationToken,
        ) -> Result<TaskOutcome, HarnessError> {
            if let HarnessCommand::OmpYolo { ref prompt, .. } = req.command {
                self.seen_prompts.lock().unwrap().push(prompt.clone());
            }
            let mut collected_artifacts = Vec::new();
            for path in req.expected_output_artifacts {
                collected_artifacts.push((path, b"# Plan v1\nDo the work".to_vec()));
            }
            Ok(TaskOutcome {
                exit_code: 0,
                stdout: "ok".to_owned(),
                stderr: String::new(),
                cost_usd: Some(0.25),
                structured_output: None,
                collected_artifacts,
                output_revision_ref: req.publish_revision_ref,
                output_commit_sha: Some("deadbeef".to_owned()),
            })
        }

        async fn inspect(
            &self,
            _external_id: &ExternalExecutionId,
        ) -> Result<Option<ExternalExecutionState>, HarnessError> {
            Ok(None)
        }

        async fn cleanup(&self, _external_id: &ExternalExecutionId) -> Result<(), HarnessError> {
            Ok(())
        }

        async fn list_managed(&self) -> Result<Vec<ExternalExecutionState>, HarnessError> {
            Ok(Vec::new())
        }
    }

    #[tokio::test]
    async fn full_walking_skeleton_with_reject_loop_and_approve_succeeds() {
        let store = Arc::new(FakeStore::new());
        let harness = Arc::new(StubHarness::new());
        let clock = Arc::new(FixedClock(Utc.with_ymd_and_hms(2026, 12, 15, 12, 0, 0).unwrap()));
        let worker = Worker::new(
            WorkerConfig::default_for(WorkerId::parse("worker-1").unwrap()),
            store.clone(),
            store.clone(),
            harness.clone(),
            clock.clone(),
        );

        let key = IdempotencyKey::parse("run-req-1").unwrap();
        let run = store
            .create_run_idempotent(
                "test-principal",
                &key,
                &CreateRunRequest {
                    workflow_name: "walking-skeleton".to_owned(),
                    workflow_yaml: "version: 1".to_owned(),
                    repo_url: "/tmp/repo".to_owned(),
                    base_commit_sha: "abc1234".to_owned(),
                    prompt: "Add a health endpoint".to_owned(),
                    verify_command: vec!["cargo".to_owned(), "test".to_owned()],
                    model: None,
                    limits: RunLimits::default(),
                },
                clock.now(),
            )
            .await
            .unwrap()
            .into_inner();

        // Step 1: DraftPlan -> pauses at WaitForApproval
        assert!(worker.step_once(CancellationToken::new()).await.unwrap());
        let run_waiting = store.get_run(run.id).await.unwrap();
        assert!(matches!(run_waiting.status, RunStatus::WaitingApproval { .. }));

        // No ready tasks while waiting for approval
        assert!(!worker.step_once(CancellationToken::new()).await.unwrap());

        // Reject with feedback -> schedules second DraftPlan with feedback
        let reject_key = IdempotencyKey::parse("reject-1").unwrap();
        let rejected = store
            .decide_approval_idempotent(
                &reject_key,
                run.id,
                "igor",
                &ApprovalDecision::Reject {
                    feedback: "Include readiness check too".to_owned(),
                },
                clock.now(),
            )
            .await
            .unwrap();
        assert_eq!(rejected.status, ApprovalStatus::Rejected);

        // Step 2: Re-run DraftPlan with feedback
        assert!(worker.step_once(CancellationToken::new()).await.unwrap());
        {
            let prompts = harness.seen_prompts.lock().unwrap();
            assert_eq!(prompts.len(), 2);
            assert!(prompts[1].contains("Include readiness check too"));
        }

        // Approve -> schedules Implement -> Verify -> Publish -> Succeeded
        let approve_key = IdempotencyKey::parse("approve-1").unwrap();
        let approved = store
            .decide_approval_idempotent(
                &approve_key,
                run.id,
                "igor",
                &ApprovalDecision::Approve { comment: None },
                clock.now(),
            )
            .await
            .unwrap();
        assert_eq!(approved.status, ApprovalStatus::Approved);

        assert!(worker.step_once(CancellationToken::new()).await.unwrap()); // Implement
        assert!(worker.step_once(CancellationToken::new()).await.unwrap()); // Verify
        assert!(worker.step_once(CancellationToken::new()).await.unwrap()); // Publish

        let final_run = store.get_run(run.id).await.unwrap();
        assert_eq!(final_run.status, RunStatus::Succeeded);
        let events = store.list_events(run.id, 0, 100).await.unwrap();
        assert!(events.iter().any(|e| e.event_type == "ApprovalRejected"));
        assert!(events.iter().any(|e| e.event_type == "ApprovalGranted"));
        assert!(events.iter().any(|e| e.event_type == "RunCompleted"));
    }

    #[tokio::test]
    async fn idempotency_key_returns_cached_run_or_rejects_mismatched_payload() {
        let store = FakeStore::new();
        let now = Utc.with_ymd_and_hms(2026, 12, 15, 12, 0, 0).unwrap();
        let key = IdempotencyKey::parse("same-key").unwrap();
        let req1 = CreateRunRequest {
            workflow_name: "w1".to_owned(),
            workflow_yaml: "v1".to_owned(),
            repo_url: "/repo".to_owned(),
            base_commit_sha: "abc".to_owned(),
            prompt: "Do A".to_owned(),
            verify_command: vec![],
            model: None,
            limits: RunLimits::default(),
        };
        let r1 = store.create_run_idempotent("alice", &key, &req1, now).await.unwrap();
        let r2 = store.create_run_idempotent("alice", &key, &req1, now).await.unwrap();
        assert!(matches!(r1, crate::model::IdempotentOutcome::Created(_)));
        assert!(matches!(r2, crate::model::IdempotentOutcome::Replayed(_)));
        assert_eq!(r1.into_inner().id, r2.into_inner().id);

        let mut req2 = req1;
        req2.prompt = "Do B".to_owned();
        let err = store.create_run_idempotent("alice", &key, &req2, now).await.unwrap_err();
        assert!(matches!(err, StoreError::IdempotencyConflict { .. }));
    }

    #[tokio::test]
    async fn transient_timeout_schedules_durable_retry_and_sweep_promotes() {
        struct FailOnceHarness(std::sync::atomic::AtomicBool);
        #[async_trait]
        impl HarnessRunner for FailOnceHarness {
            async fn execute(&self, req: HarnessRequest, _: Instant, _: CancellationToken) -> Result<TaskOutcome, HarnessError> {
                if !self.0.swap(true, std::sync::atomic::Ordering::AcqRel) {
                    return Err(HarnessError::Timeout);
                }
                let collected = req.expected_output_artifacts.into_iter().map(|p| (p, b"# Plan".to_vec())).collect();
                Ok(TaskOutcome { exit_code: 0, stdout: String::new(), stderr: String::new(), cost_usd: Some(0.1), structured_output: None, collected_artifacts: collected, output_revision_ref: None, output_commit_sha: None })
            }
            async fn inspect(&self, _: &ExternalExecutionId) -> Result<Option<ExternalExecutionState>, HarnessError> { Ok(None) }
            async fn cleanup(&self, _: &ExternalExecutionId) -> Result<(), HarnessError> { Ok(()) }
            async fn list_managed(&self) -> Result<Vec<ExternalExecutionState>, HarnessError> { Ok(vec![]) }
        }

        let policy = RetryPolicy::default();
        assert!(policy.backoff_with_unit_jitter(10, 1.0) <= policy.max_interval);

        let store = Arc::new(FakeStore::new());
        let t0 = Utc.with_ymd_and_hms(2026, 12, 15, 12, 0, 0).unwrap();
        let clock_state = Arc::new(Mutex::new(t0));
        struct MovableClock(Arc<Mutex<chrono::DateTime<Utc>>>);
        impl Clock for MovableClock {
            fn now(&self) -> chrono::DateTime<Utc> { *self.0.lock().unwrap() }
        }
        let clock = Arc::new(MovableClock(Arc::clone(&clock_state)));
        let worker = Worker::new(
            WorkerConfig::default_for(WorkerId::parse("w-retry").unwrap()),
            store.clone(), store.clone(), Arc::new(FailOnceHarness(std::sync::atomic::AtomicBool::new(false))), clock,
        );
        let run = store.create_run_idempotent("test-principal", &IdempotencyKey::parse("retry-run").unwrap(), &CreateRunRequest {
            workflow_name: "w".to_owned(), workflow_yaml: "v1".to_owned(), repo_url: "/r".to_owned(),
            base_commit_sha: "abc".to_owned(), prompt: "p".to_owned(), verify_command: vec![], model: None, limits: RunLimits::default(),
        }, t0).await.unwrap().into_inner();

        assert!(worker.step_once(CancellationToken::new()).await.unwrap());
        assert_eq!(store.list_tasks(run.id).await.unwrap()[0].status, TaskStatus::RetryScheduled);

        *clock_state.lock().unwrap() = t0 + ChronoDuration::seconds(120);
        assert_eq!(worker.sweep_once().await.unwrap().promoted_retries, 1);
        assert!(worker.step_once(CancellationToken::new()).await.unwrap());
        assert!(matches!(store.get_run(run.id).await.unwrap().status, RunStatus::WaitingApproval { .. }));
    }
}
