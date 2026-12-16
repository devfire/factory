use crate::dsl_exec;
use crate::error::{DomainError, StoreError};
use crate::ids::{
    ApprovalId, ArtifactId, AttemptId, ExternalExecutionId, IdempotencyKey, LeaseEpoch,
    RelativeArtifactPath, RevisionId, RunId, Sha256Hex, TaskId, WorkerId,
};
use crate::model::{
    ApprovalDecision, ApprovalRequest, ApprovalStatus, Artifact, ArtifactSummary, ClaimedTask,
    CreateRunRequest, IdempotencyPolicy, IdempotentOutcome, MAX_ARTIFACT_BYTES, RunEvent,
    RunStatus, TaskAttempt, TaskStatus, WorkflowRun, WorkflowTask, WorkspaceRevision,
};
use crate::ports::{
    ArtifactStore, CompleteTaskTransition, FailTaskTransition, MAX_EVENTS_PAGE_QUERY,
    NextRunAction, RunStore, ScheduleRetryTransition, SweepReport,
};
use async_trait::async_trait;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Debug, Clone)]
struct IdempotencyEntry {
    fingerprint: Sha256Hex,
    response_json: serde_json::Value,
}

#[derive(Debug, Default)]
struct InnerState {
    runs: HashMap<RunId, WorkflowRun>,
    tasks: HashMap<TaskId, WorkflowTask>,
    attempts: HashMap<AttemptId, TaskAttempt>,
    approvals: HashMap<ApprovalId, ApprovalRequest>,
    revisions: HashMap<RevisionId, WorkspaceRevision>,
    artifacts: HashMap<ArtifactId, Artifact>,
    events: Vec<RunEvent>,
    idempotency: HashMap<(String, String), IdempotencyEntry>,
    next_event_seq: i64,
}

/// In-memory `RunStore` + `ArtifactStore` with full fencing, idempotency, and event semantics.
#[derive(Debug, Default, Clone)]
pub struct FakeStore {
    inner: Arc<Mutex<InnerState>>,
}

impl FakeStore {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn push_event(
        state: &mut InnerState,
        run_id: RunId,
        task_id: Option<TaskId>,
        event_type: &str,
        payload_json: serde_json::Value,
        now: DateTime<Utc>,
    ) {
        state.next_event_seq = state.next_event_seq.saturating_add(1);
        state.events.push(RunEvent {
            seq: state.next_event_seq,
            run_id,
            task_id,
            event_type: event_type.to_owned(),
            payload_json,
            created_at: now,
        });
    }

    fn lock_state(&self) -> Result<std::sync::MutexGuard<'_, InnerState>, StoreError> {
        self.inner.lock().map_err(|_| StoreError::Backend {
            message: "fake store mutex poisoned".to_owned(),
            source: None,
        })
    }
}

#[async_trait]
impl RunStore for FakeStore {
    async fn create_run_idempotent(
        &self,
        principal: &str,
        idempotency_key: &IdempotencyKey,
        req: &CreateRunRequest,
        now: DateTime<Utc>,
    ) -> Result<IdempotentOutcome<WorkflowRun>, StoreError> {
        let fingerprint = fingerprint_json(req)?;
        let scope = format!("create_run:{principal}");
        let key_pair = (scope.clone(), idempotency_key.as_str().to_owned());

        let mut state = self.lock_state()?;
        if let Some(existing) = state.idempotency.get(&key_pair) {
            if existing.fingerprint != fingerprint {
                return Err(StoreError::IdempotencyConflict {
                    scope,
                    key: idempotency_key.as_str().to_owned(),
                });
            }
            let run: WorkflowRun =
                serde_json::from_value(existing.response_json.clone()).map_err(|e| {
                    StoreError::Backend {
                        message: format!("cached run decode failed: {e}"),
                        source: Some(Box::new(e)),
                    }
                })?;
            return Ok(IdempotentOutcome::Replayed(run));
        }

        let (workflow, workflow_sha256) = dsl_exec::parse_workflow(&req.workflow_yaml)?;
        let (initial_state, initial_policy) = dsl_exec::initial_state_for(&workflow)?;

        let run_id = RunId::new();
        let wall_secs = i64::try_from(req.limits.max_wall_clock_seconds).unwrap_or(i64::MAX);
        let wall_clock_deadline_at = now + ChronoDuration::seconds(wall_secs);

        let run = WorkflowRun {
            id: run_id,
            workflow_name: req.workflow_name.clone(),
            workflow_yaml: req.workflow_yaml.clone(),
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

        let base_rev_id = RevisionId::new();
        let base_rev = WorkspaceRevision {
            id: base_rev_id,
            run_id,
            repo_url: req.repo_url.clone(),
            base_commit_sha: req.base_commit_sha.clone(),
            revision_ref: req.base_commit_sha.clone(),
            parent_revision_id: None,
            created_by_task_id: None,
            created_at: now,
        };

        let task_id = TaskId::new();
        let task = WorkflowTask {
            id: task_id,
            run_id,
            state_name: initial_state,
            visit_index: 1,
            status: TaskStatus::Ready,
            idempotency_policy: initial_policy,
            input_revision_id: Some(base_rev_id),
            output_revision_id: None,
            input_json: serde_json::json!({ "prompt": req.prompt }),
            output_json: None,
            lease_owner: None,
            lease_epoch: LeaseEpoch::ZERO,
            lease_expires_at: None,
            next_run_at: None,
            created_at: now,
            updated_at: now,
        };

        state.runs.insert(run_id, run.clone());
        state.revisions.insert(base_rev_id, base_rev);
        state.tasks.insert(task_id, task);
        Self::push_event(
            &mut state,
            run_id,
            Some(task_id),
            "RunCreated",
            serde_json::json!({ "workflow_name": req.workflow_name }),
            now,
        );

        let response_json = serde_json::to_value(&run).map_err(|e| StoreError::Backend {
            message: format!("serialize run failed: {e}"),
            source: Some(Box::new(e)),
        })?;
        state.idempotency.insert(
            key_pair,
            IdempotencyEntry {
                fingerprint,
                response_json,
            },
        );
        Ok(IdempotentOutcome::Created(run))
    }

    async fn claim_next_task(
        &self,
        worker_id: &WorkerId,
        lease_ttl: Duration,
        now: DateTime<Utc>,
    ) -> Result<Option<ClaimedTask>, StoreError> {
        let mut state = self.lock_state()?;
        let mut candidates: Vec<(DateTime<Utc>, TaskId)> = state
            .tasks
            .values()
            .filter(|t| t.status == TaskStatus::Ready)
            .map(|t| (t.created_at, t.id))
            .collect();
        candidates.sort_by_key(|(created, id)| (*created, *id));

        let Some((_, task_id)) = candidates.first().copied() else {
            return Ok(None);
        };

        let lease_secs = i64::try_from(lease_ttl.as_secs()).unwrap_or(60);
        let lease_expires_at = now + ChronoDuration::seconds(lease_secs);

        let (run_id, new_epoch, input_rev_id, task_snapshot) = {
            let task = state
                .tasks
                .get_mut(&task_id)
                .ok_or(StoreError::TaskNotFound(task_id))?;
            task.status = TaskStatus::Running;
            task.lease_owner = Some(worker_id.clone());
            task.lease_epoch = task.lease_epoch.next();
            task.lease_expires_at = Some(lease_expires_at);
            task.updated_at = now;
            (
                task.run_id,
                task.lease_epoch,
                task.input_revision_id,
                task.clone(),
            )
        };

        let run_snapshot = {
            let run = state
                .runs
                .get_mut(&run_id)
                .ok_or(StoreError::RunNotFound(run_id))?;
            if matches!(run.status, RunStatus::Pending) {
                run.status = RunStatus::Running;
                run.updated_at = now;
            }
            run.clone()
        };

        let input_revision = input_rev_id.and_then(|id| state.revisions.get(&id).cloned());
        Self::push_event(
            &mut state,
            run_id,
            Some(task_id),
            "TaskClaimed",
            serde_json::json!({
                "worker_id": worker_id.as_str(),
                "lease_epoch": new_epoch.as_i64(),
                "state_name": task_snapshot.state_name.as_str(),
            }),
            now,
        );

        Ok(Some(ClaimedTask {
            run: run_snapshot,
            task: task_snapshot,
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
        let mut state = self.lock_state()?;
        let task = state
            .tasks
            .get_mut(&task_id)
            .ok_or(StoreError::TaskNotFound(task_id))?;
        if task.status != TaskStatus::Running
            || task.lease_owner.as_ref() != Some(lease_owner)
            || task.lease_epoch != lease_epoch
        {
            return Err(StoreError::StaleLease {
                task_id,
                expected: lease_epoch,
            });
        }
        let lease_secs = i64::try_from(lease_ttl.as_secs()).unwrap_or(60);
        task.lease_expires_at = Some(now + ChronoDuration::seconds(lease_secs));
        task.updated_at = now;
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
        let mut state = self.lock_state()?;
        let task = state
            .tasks
            .get(&task_id)
            .ok_or(StoreError::TaskNotFound(task_id))?;
        if task.status != TaskStatus::Running
            || task.lease_owner.as_ref() != Some(lease_owner)
            || task.lease_epoch != lease_epoch
        {
            return Err(StoreError::StaleLease {
                task_id,
                expected: lease_epoch,
            });
        }
        let existing_count = state
            .attempts
            .values()
            .filter(|a| a.task_id == task_id)
            .count();
        let attempt_number = u32::try_from(existing_count.saturating_add(1)).unwrap_or(u32::MAX);
        let attempt = TaskAttempt {
            id: AttemptId::new(),
            task_id,
            attempt_number,
            external_execution_id: external_id.clone(),
            status: "running".to_owned(),
            exit_code: None,
            cost_usd: None,
            error_kind: None,
            started_at: now,
            finished_at: None,
        };
        state.attempts.insert(attempt.id, attempt.clone());
        Ok(attempt)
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
        let mut state = self.lock_state()?;
        let attempt = state
            .attempts
            .get_mut(&attempt_id)
            .ok_or_else(|| StoreError::InvalidTransition {
                reason: format!("attempt {attempt_id} not found"),
            })?;
        attempt.status = status.to_owned();
        attempt.exit_code = exit_code;
        attempt.cost_usd = cost_usd;
        attempt.error_kind = error_kind.map(str::to_owned);
        attempt.finished_at = Some(now);
        Ok(())
    }

    async fn complete_task_fenced(
        &self,
        transition: CompleteTaskTransition,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        let mut state = self.lock_state()?;

        let (prev_input_rev_id, state_name) = {
            let task = state
                .tasks
                .get(&transition.task_id)
                .ok_or(StoreError::TaskNotFound(transition.task_id))?;
            if task.status != TaskStatus::Running
                || task.lease_owner.as_ref() != Some(&transition.lease_owner)
                || task.lease_epoch != transition.lease_epoch
            {
                return Err(StoreError::StaleLease {
                    task_id: transition.task_id,
                    expected: transition.lease_epoch,
                });
            }
            (task.input_revision_id, task.state_name.clone())
        };

        let output_rev_id = if let Some(new_rev) = transition.output_revision {
            let rev_id = RevisionId::new();
            state.revisions.insert(
                rev_id,
                WorkspaceRevision {
                    id: rev_id,
                    run_id: transition.run_id,
                    repo_url: new_rev.repo_url,
                    base_commit_sha: new_rev.base_commit_sha,
                    revision_ref: new_rev.revision_ref,
                    parent_revision_id: new_rev.parent_revision_id,
                    created_by_task_id: Some(transition.task_id),
                    created_at: now,
                },
            );
            Some(rev_id)
        } else {
            None
        };

        {
            let task = state
                .tasks
                .get_mut(&transition.task_id)
                .ok_or(StoreError::TaskNotFound(transition.task_id))?;
            task.status = TaskStatus::Succeeded;
            task.output_json = Some(transition.output_json);
            task.output_revision_id = output_rev_id;
            task.lease_owner = None;
            task.lease_expires_at = None;
            task.updated_at = now;
        }

        Self::push_event(
            &mut state,
            transition.run_id,
            Some(transition.task_id),
            "StepCompleted",
            serde_json::json!({ "state_name": state_name.as_str() }),
            now,
        );

        let next_rev_for_child = output_rev_id.or(prev_input_rev_id);

        match transition.next {
            NextRunAction::ScheduleTask {
                state_name: next_state,
                idempotency_policy: policy,
                input_json,
                use_output_revision,
            } => {
                let prior_visits = state
                    .tasks
                    .values()
                    .filter(|t| t.run_id == transition.run_id && t.state_name == next_state)
                    .count();
                let visit_index = u32::try_from(prior_visits.saturating_add(1)).unwrap_or(u32::MAX);
                let next_task_id = TaskId::new();
                state.tasks.insert(
                    next_task_id,
                    WorkflowTask {
                        id: next_task_id,
                        run_id: transition.run_id,
                        state_name: next_state.clone(),
                        visit_index,
                        status: TaskStatus::Ready,
                        idempotency_policy: policy,
                        input_revision_id: if use_output_revision {
                            next_rev_for_child
                        } else {
                            prev_input_rev_id
                        },
                        output_revision_id: None,
                        input_json,
                        output_json: None,
                        lease_owner: None,
                        lease_epoch: LeaseEpoch::ZERO,
                        lease_expires_at: None,
                        next_run_at: None,
                        created_at: now,
                        updated_at: now,
                    },
                );
                let run = state
                    .runs
                    .get_mut(&transition.run_id)
                    .ok_or(StoreError::RunNotFound(transition.run_id))?;
                run.transitions_count = run.transitions_count.saturating_add(1);
                run.active_seconds = run
                    .active_seconds
                    .saturating_add(transition.active_seconds_delta);
                run.cost_usd += transition.cost_delta_usd;
                run.updated_at = now;
            }
            NextRunAction::WaitForApproval {
                state_name: gate_state,
                binding,
                prompt,
                timeout,
            } => {
                let approval_id = ApprovalId::new();
                let approval_task_id = TaskId::new();
                let timeout_secs = i64::try_from(timeout.as_secs()).unwrap_or(86_400);
                let expires_at = now + ChronoDuration::seconds(timeout_secs);

                state.tasks.insert(
                    approval_task_id,
                    WorkflowTask {
                        id: approval_task_id,
                        run_id: transition.run_id,
                        state_name: gate_state,
                        visit_index: 1,
                        status: TaskStatus::WaitingApproval,
                        idempotency_policy: IdempotencyPolicy::SafeToRepeat,
                        input_revision_id: prev_input_rev_id,
                        output_revision_id: None,
                        input_json: serde_json::json!({ "approval_id": approval_id }),
                        output_json: None,
                        lease_owner: None,
                        lease_epoch: LeaseEpoch::ZERO,
                        lease_expires_at: None,
                        next_run_at: None,
                        created_at: now,
                        updated_at: now,
                    },
                );

                state.approvals.insert(
                    approval_id,
                    ApprovalRequest {
                        id: approval_id,
                        run_id: transition.run_id,
                        task_id: approval_task_id,
                        binding: binding.clone(),
                        prompt,
                        status: ApprovalStatus::Pending,
                        reviewer: None,
                        feedback: None,
                        created_at: now,
                        expires_at,
                        resolved_at: None,
                    },
                );

                let run = state
                    .runs
                    .get_mut(&transition.run_id)
                    .ok_or(StoreError::RunNotFound(transition.run_id))?;
                run.status = RunStatus::WaitingApproval { approval_id };
                run.transitions_count = run.transitions_count.saturating_add(1);
                run.active_seconds = run
                    .active_seconds
                    .saturating_add(transition.active_seconds_delta);
                run.cost_usd += transition.cost_delta_usd;
                run.updated_at = now;

                Self::push_event(
                    &mut state,
                    transition.run_id,
                    Some(approval_task_id),
                    "ApprovalRequested",
                    serde_json::json!({
                        "approval_id": approval_id,
                        "plan_artifact_id": binding.plan_artifact_id,
                        "plan_sha256": binding.plan_sha256.as_str(),
                    }),
                    now,
                );
            }
            NextRunAction::FinishRun { status } => {
                let run = state
                    .runs
                    .get_mut(&transition.run_id)
                    .ok_or(StoreError::RunNotFound(transition.run_id))?;
                run.status = status.clone();
                run.transitions_count = run.transitions_count.saturating_add(1);
                run.active_seconds = run
                    .active_seconds
                    .saturating_add(transition.active_seconds_delta);
                run.cost_usd += transition.cost_delta_usd;
                run.updated_at = now;

                Self::push_event(
                    &mut state,
                    transition.run_id,
                    Some(transition.task_id),
                    "RunCompleted",
                    serde_json::json!({ "status": status.as_db_str() }),
                    now,
                );
            }
        }

        Ok(())
    }

    async fn fail_task_fenced(
        &self,
        failure: FailTaskTransition,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        let mut state = self.lock_state()?;
        {
            let task = state
                .tasks
                .get_mut(&failure.task_id)
                .ok_or(StoreError::TaskNotFound(failure.task_id))?;
            if task.status != TaskStatus::Running
                || task.lease_owner.as_ref() != Some(&failure.lease_owner)
                || task.lease_epoch != failure.lease_epoch
            {
                return Err(StoreError::StaleLease {
                    task_id: failure.task_id,
                    expected: failure.lease_epoch,
                });
            }
            task.status = failure.task_status;
            task.lease_owner = None;
            task.lease_expires_at = None;
            task.updated_at = now;
        }

        let run = state
            .runs
            .get_mut(&failure.run_id)
            .ok_or(StoreError::RunNotFound(failure.run_id))?;
        run.status = RunStatus::Failed {
            error_code: failure.error_code.clone(),
            message: failure.message.clone(),
        };
        run.updated_at = now;

        Self::push_event(
            &mut state,
            failure.run_id,
            Some(failure.task_id),
            "TaskFailed",
            serde_json::json!({
                "task_status": failure.task_status.as_db_str(),
                "error_code": failure.error_code,
                "message": failure.message,
            }),
            now,
        );
        Ok(())
    }

    async fn schedule_retry_fenced(
        &self,
        retry: ScheduleRetryTransition,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        let mut state = self.lock_state()?;
        let task = state.tasks.get_mut(&retry.task_id).ok_or(StoreError::TaskNotFound(retry.task_id))?;
        if task.status != TaskStatus::Running
            || task.lease_owner.as_ref() != Some(&retry.lease_owner)
            || task.lease_epoch != retry.lease_epoch
        {
            return Err(StoreError::StaleLease { task_id: retry.task_id, expected: retry.lease_epoch });
        }
        task.status = TaskStatus::RetryScheduled;
        task.lease_owner = None;
        task.lease_expires_at = None;
        task.next_run_at = Some(retry.next_run_at);
        task.updated_at = now;
        Self::push_event(
            &mut state, retry.run_id, Some(retry.task_id), "TaskRetryScheduled",
            serde_json::json!({ "next_run_at": retry.next_run_at, "error_code": retry.error_code, "message": retry.message }),
            now,
        );
        Ok(())
    }

    async fn sweep_maintenance(&self, now: DateTime<Utc>, batch_limit: u32) -> Result<SweepReport, StoreError> {
        let mut state = self.lock_state()?;
        let limit = usize::try_from(batch_limit).unwrap_or(50);
        let mut r = SweepReport::default();

        // 1. Reclaim expired running leases.
        let expired: Vec<_> = state.tasks.values()
            .filter(|t| t.status == TaskStatus::Running && t.lease_expires_at.is_some_and(|e| e <= now))
            .take(limit).map(|t| (t.id, t.run_id, t.idempotency_policy)).collect();
        for (tid, rid, policy) in expired {
            for a in state.attempts.values_mut().filter(|a| a.task_id == tid && a.status == "running") {
                a.status = "lease_expired".to_owned();
                a.finished_at = Some(now);
            }
            if let Some(t) = state.tasks.get_mut(&tid) {
                t.lease_owner = None; t.lease_expires_at = None; t.lease_epoch = t.lease_epoch.next(); t.updated_at = now;
                t.status = if policy == IdempotencyPolicy::RequiresReconciliation { r.marked_outcome_unknown += 1; TaskStatus::OutcomeUnknown } else { r.reclaimed_ready += 1; TaskStatus::Ready };
            }
            if policy == IdempotencyPolicy::RequiresReconciliation {
                if let Some(run) = state.runs.get_mut(&rid) { run.status = RunStatus::Failed { error_code: "OutcomeUnknown".to_owned(), message: "lease expired on non-idempotent task".to_owned() }; run.updated_at = now; }
                Self::push_event(&mut state, rid, Some(tid), "TaskOutcomeUnknown", serde_json::json!({}), now);
            } else {
                Self::push_event(&mut state, rid, Some(tid), "TaskLeaseExpired", serde_json::json!({"action": "requeued_ready"}), now);
            }
        }

        // 2. Promote due retries.
        let due: Vec<_> = state.tasks.values()
            .filter(|t| t.status == TaskStatus::RetryScheduled && t.next_run_at.is_some_and(|n| n <= now))
            .take(limit).map(|t| (t.id, t.run_id)).collect();
        for (tid, rid) in due {
            if let Some(t) = state.tasks.get_mut(&tid) { t.status = TaskStatus::Ready; t.next_run_at = None; t.updated_at = now; r.promoted_retries += 1; }
            Self::push_event(&mut state, rid, Some(tid), "TaskRetryPromoted", serde_json::json!({}), now);
        }

        // 3. Expire pending approvals.
        let approvals: Vec<_> = state.approvals.values()
            .filter(|a| a.status == ApprovalStatus::Pending && a.expires_at <= now)
            .take(limit).map(|a| (a.id, a.run_id, a.task_id)).collect();
        for (aid, rid, tid) in approvals {
            if let Some(a) = state.approvals.get_mut(&aid) { a.status = ApprovalStatus::TimedOut; a.resolved_at = Some(now); }
            if let Some(t) = state.tasks.get_mut(&tid).filter(|t| t.status == TaskStatus::WaitingApproval) { t.status = TaskStatus::Cancelled; t.updated_at = now; }
            if let Some(run) = state.runs.get_mut(&rid).filter(|run| matches!(run.status, RunStatus::WaitingApproval { .. })) { run.status = RunStatus::TimedOut; run.updated_at = now; }
            r.expired_approvals += 1;
            Self::push_event(&mut state, rid, Some(tid), "ApprovalTimedOut", serde_json::json!({"approval_id": aid}), now);
        }

        // 4. Enforce wall_clock_deadline_at.
        let overdue: Vec<_> = state.runs.values()
            .filter(|run| matches!(run.status, RunStatus::Pending | RunStatus::Running | RunStatus::WaitingApproval { .. }) && run.wall_clock_deadline_at <= now)
            .take(limit).map(|run| run.id).collect();
        for rid in overdue {
            if let Some(run) = state.runs.get_mut(&rid) { run.status = RunStatus::TimedOut; run.updated_at = now; }
            for t in state.tasks.values_mut().filter(|t| t.run_id == rid && matches!(t.status, TaskStatus::Blocked | TaskStatus::Ready | TaskStatus::Running | TaskStatus::WaitingApproval | TaskStatus::RetryScheduled)) {
                t.status = TaskStatus::Cancelled;
                t.lease_owner = None;
                t.lease_expires_at = None;
                t.lease_epoch = t.lease_epoch.next();
                t.updated_at = now;
            }
            for a in state.approvals.values_mut().filter(|a| a.run_id == rid && a.status == ApprovalStatus::Pending) {
                a.status = ApprovalStatus::TimedOut;
                a.resolved_at = Some(now);
            }
            r.timed_out_runs += 1;
            Self::push_event(&mut state, rid, None, "RunTimedOut", serde_json::json!({"reason": "wall_clock_deadline_exceeded"}), now);
        }
        Ok(r)
    }

    async fn decide_approval_idempotent(
        &self,
        idempotency_key: &IdempotencyKey,
        run_id: RunId,
        reviewer: &str,
        decision: &ApprovalDecision,
        now: DateTime<Utc>,
    ) -> Result<ApprovalRequest, StoreError> {
        let fingerprint = fingerprint_json(&serde_json::json!({
            "run_id": run_id,
            "reviewer": reviewer,
            "decision": decision,
        }))?;
        let scope = format!("approval:{run_id}");
        let key_pair = (scope.clone(), idempotency_key.as_str().to_owned());

        let mut state = self.lock_state()?;
        if let Some(existing) = state.idempotency.get(&key_pair) {
            if existing.fingerprint != fingerprint {
                return Err(StoreError::IdempotencyConflict {
                    scope,
                    key: idempotency_key.as_str().to_owned(),
                });
            }
            let approval: ApprovalRequest =
                serde_json::from_value(existing.response_json.clone()).map_err(|e| {
                    StoreError::Backend {
                        message: format!("cached approval decode failed: {e}"),
                        source: Some(Box::new(e)),
                    }
                })?;
            return Ok(approval);
        }

        let approval_id = state
            .approvals
            .values()
            .filter(|a| a.run_id == run_id && a.status == ApprovalStatus::Pending)
            .max_by_key(|a| a.created_at)
            .map(|a| a.id)
            .ok_or_else(|| StoreError::InvalidTransition {
                reason: format!("no pending approval for run {run_id}"),
            })?;

        let (approval_snapshot, approval_task_id, input_rev_id) = {
            let approval = state
                .approvals
                .get_mut(&approval_id)
                .ok_or(StoreError::ApprovalNotFound(approval_id))?;
            if approval.expires_at <= now {
                return Err(StoreError::InvalidTransition {
                    reason: format!("approval {approval_id} has expired"),
                });
            }
            match decision {
                ApprovalDecision::Approve { comment } => {
                    approval.status = ApprovalStatus::Approved;
                    approval.feedback = comment.clone();
                }
                ApprovalDecision::Reject { feedback } => {
                    approval.status = ApprovalStatus::Rejected;
                    approval.feedback = Some(feedback.clone());
                }
            }
            approval.reviewer = Some(reviewer.to_owned());
            approval.resolved_at = Some(now);
            let task_id = approval.task_id;
            let snap = approval.clone();
            let rev_id = state
                .tasks
                .get(&task_id)
                .and_then(|t| t.input_revision_id);
            (snap, task_id, rev_id)
        };

        let gate_state_name = if let Some(gate_task) = state.tasks.get_mut(&approval_task_id) {
            gate_task.status = TaskStatus::Succeeded;
            gate_task.updated_at = now;
            gate_task.state_name.as_str().to_owned()
        } else {
            return Err(StoreError::TaskNotFound(approval_task_id));
        };

        let workflow_yaml = state
            .runs
            .get(&run_id)
            .ok_or(StoreError::RunNotFound(run_id))?
            .workflow_yaml
            .clone();
        let (workflow, _) = dsl_exec::parse_workflow(&workflow_yaml)?;
        let (approved, input_json, event_type) = match decision {
            ApprovalDecision::Approve { .. } => (
                true,
                serde_json::json!({
                    "approval_id": approval_snapshot.id,
                    "binding": approval_snapshot.binding,
                }),
                "ApprovalGranted",
            ),
            ApprovalDecision::Reject { feedback } => (
                false,
                serde_json::json!({
                    "approval_feedback": feedback,
                    "rejected_approval_id": approval_snapshot.id,
                }),
                "ApprovalRejected",
            ),
        };
        let (next_state_name, next_policy) =
            dsl_exec::approval_decision_target(&workflow, &gate_state_name, approved)?;
        let prior_visits = state
            .tasks
            .values()
            .filter(|t| t.run_id == run_id && t.state_name == next_state_name)
            .count();
        let next_task_id = TaskId::new();
        state.tasks.insert(
            next_task_id,
            WorkflowTask {
                id: next_task_id,
                run_id,
                state_name: next_state_name,
                visit_index: u32::try_from(prior_visits.saturating_add(1)).unwrap_or(u32::MAX),
                status: TaskStatus::Ready,
                idempotency_policy: next_policy,
                input_revision_id: input_rev_id,
                output_revision_id: None,
                input_json,
                output_json: None,
                lease_owner: None,
                lease_epoch: LeaseEpoch::ZERO,
                lease_expires_at: None,
                next_run_at: None,
                created_at: now,
                updated_at: now,
            },
        );

        if let Some(run) = state.runs.get_mut(&run_id) {
            run.status = RunStatus::Running;
            run.transitions_count = run.transitions_count.saturating_add(1);
            run.updated_at = now;
        }

        Self::push_event(
            &mut state,
            run_id,
            Some(approval_task_id),
            event_type,
            serde_json::json!({
                "approval_id": approval_snapshot.id,
                "reviewer": reviewer,
            }),
            now,
        );

        let response_json =
            serde_json::to_value(&approval_snapshot).map_err(|e| StoreError::Backend {
                message: format!("serialize approval failed: {e}"),
                source: Some(Box::new(e)),
            })?;
        state.idempotency.insert(
            key_pair,
            IdempotencyEntry {
                fingerprint,
                response_json,
            },
        );

        Ok(approval_snapshot)
    }

    async fn get_run(&self, run_id: RunId) -> Result<WorkflowRun, StoreError> {
        let state = self.lock_state()?;
        state
            .runs
            .get(&run_id)
            .cloned()
            .ok_or(StoreError::RunNotFound(run_id))
    }

    async fn list_runs(&self, limit: u32) -> Result<Vec<WorkflowRun>, StoreError> {
        let state = self.lock_state()?;
        let mut runs: Vec<WorkflowRun> = state.runs.values().cloned().collect();
        runs.sort_by_key(|a| std::cmp::Reverse(a.created_at));
        runs.truncate(usize::try_from(limit).unwrap_or(100));
        Ok(runs)
    }

    async fn list_tasks(&self, run_id: RunId) -> Result<Vec<WorkflowTask>, StoreError> {
        let state = self.lock_state()?;
        let mut tasks: Vec<WorkflowTask> = state
            .tasks
            .values()
            .filter(|t| t.run_id == run_id)
            .cloned()
            .collect();
        tasks.sort_by_key(|t| (t.created_at, t.id));
        Ok(tasks)
    }

    async fn get_latest_approval(
        &self,
        run_id: RunId,
    ) -> Result<Option<ApprovalRequest>, StoreError> {
        let state = self.lock_state()?;
        Ok(state
            .approvals
            .values()
            .filter(|a| a.run_id == run_id)
            .max_by_key(|a| a.created_at)
            .cloned())
    }

    async fn list_events(
        &self,
        run_id: RunId,
        after_seq: i64,
        limit: u32,
    ) -> Result<Vec<RunEvent>, StoreError> {
        let state = self.lock_state()?;
        let cap = usize::try_from(limit.clamp(1, MAX_EVENTS_PAGE_QUERY)).unwrap_or(501);
        Ok(state
            .events
            .iter()
            .filter(|e| e.run_id == run_id && e.seq > after_seq)
            .take(cap)
            .cloned()
            .collect())
    }

    async fn get_revision(&self, revision_id: RevisionId) -> Result<WorkspaceRevision, StoreError> {
        let state = self.lock_state()?;
        state
            .revisions
            .get(&revision_id)
            .cloned()
            .ok_or_else(|| StoreError::InvalidTransition {
                reason: format!("revision {revision_id} not found"),
            })
    }
}

#[async_trait]
impl ArtifactStore for FakeStore {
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
        let sha256 = Sha256Hex::digest_bytes(&body);
        let artifact = Artifact {
            id: ArtifactId::new(),
            run_id,
            task_id,
            logical_path,
            content_type: content_type.to_owned(),
            sha256,
            body,
            created_at: now,
        };
        let mut state = self.lock_state()?;
        state.artifacts.insert(artifact.id, artifact.clone());
        Self::push_event(
            &mut state,
            run_id,
            Some(task_id),
            "ArtifactCreated",
            serde_json::json!({
                "artifact_id": artifact.id,
                "logical_path": artifact.logical_path.as_str(),
                "sha256": artifact.sha256.as_str(),
            }),
            now,
        );
        Ok(artifact)
    }

    async fn get_artifact(&self, artifact_id: ArtifactId) -> Result<Artifact, StoreError> {
        let state = self.lock_state()?;
        state
            .artifacts
            .get(&artifact_id)
            .cloned()
            .ok_or(StoreError::ArtifactNotFound(artifact_id))
    }

    async fn list_artifacts(&self, run_id: RunId) -> Result<Vec<Artifact>, StoreError> {
        let state = self.lock_state()?;
        let mut items: Vec<Artifact> = state
            .artifacts
            .values()
            .filter(|a| a.run_id == run_id)
            .cloned()
            .collect();
        items.sort_by_key(|a| (a.created_at, a.id));
        Ok(items)
    }

    async fn list_artifact_summaries(
        &self,
        run_id: RunId,
    ) -> Result<Vec<ArtifactSummary>, StoreError> {
        let state = self.lock_state()?;
        let mut items: Vec<ArtifactSummary> = state
            .artifacts
            .values()
            .filter(|a| a.run_id == run_id)
            .map(|a| ArtifactSummary {
                id: a.id,
                run_id: a.run_id,
                task_id: a.task_id,
                logical_path: a.logical_path.clone(),
                content_type: a.content_type.clone(),
                sha256: a.sha256.clone(),
                size_bytes: u64::try_from(a.body.len()).unwrap_or(u64::MAX),
                created_at: a.created_at,
            })
            .collect();
        items.sort_by_key(|a| (a.created_at, a.id));
        Ok(items)
    }
}

fn fingerprint_json<T: serde::Serialize>(value: &T) -> Result<Sha256Hex, StoreError> {
    let bytes = serde_json::to_vec(value).map_err(|e| StoreError::Backend {
        message: format!("fingerprint serialization failed: {e}"),
        source: Some(Box::new(e)),
    })?;
    Ok(Sha256Hex::digest_bytes(&bytes))
}
