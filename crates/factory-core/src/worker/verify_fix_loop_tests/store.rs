//! In-memory run store backing the verify/fix loop tests.

use super::*;

pub(super) struct LoopState {
    pub(super) run: WorkflowRun,
    pub(super) ready: VecDeque<WorkflowTask>,
    pub(super) visits: BTreeMap<String, u32>,
    pub(super) revisions: BTreeMap<RevisionId, WorkspaceRevision>,
    pub(super) artifacts: Vec<Artifact>,
    pub(super) failed_error: Option<(String, String)>,
    pub(super) completed_outputs: Vec<serde_json::Value>,
}

pub(super) struct InMemoryLoopStore {
    pub(super) state: Mutex<LoopState>,
}

impl InMemoryLoopStore {
    pub(super) fn new(start_state: &str, now: DateTime<Utc>) -> Self {
        Self::with_workflow(PLAN_REVIEW_LOOP_YAML, start_state, now)
    }

    pub(super) fn with_workflow(
        workflow_yaml: &str,
        start_state: &str,
        now: DateTime<Utc>,
    ) -> Self {
        let run_id = RunId::new();
        let tenant_id = uuid::Uuid::new_v4();
        let plan_body = b"# Approved plan\nImplement feature X.\n".to_vec();
        let plan_artifact = Artifact {
            id: ArtifactId::new(),
            run_id,
            task_id: TaskId::new(),
            logical_path: RelativeArtifactPath::parse("plan.md").unwrap(),
            content_type: "text/markdown".to_owned(),
            sha256: Sha256Hex::digest_bytes(&plan_body),
            body: plan_body,
            created_at: now,
        };
        let impl_rev = WorkspaceRevision {
            id: RevisionId::new(),
            run_id,
            repo_url: "https://example.com/repo.git".to_owned(),
            base_commit_sha: sha('e'),
            revision_ref: "refs/factory/runs/r/implement".to_owned(),
            parent_revision_id: None,
            created_by_task_id: Some(TaskId::new()),
            created_at: now,
        };
        let run = WorkflowRun {
            id: run_id,
            tenant_id,
            workflow_id: None,
            workflow_revision: None,
            workflow_name: "python-plan-review-loop".to_owned(),
            workflow_yaml: workflow_yaml.to_owned(),
            workflow_sha256: Sha256Hex::digest_bytes(workflow_yaml.as_bytes()),
            repo_url: impl_rev.repo_url.clone(),
            repository_id: None,
            environment: std::collections::BTreeMap::new(),
            requested_by: "alice".to_owned(),
            work_item_id: None,
            origin: None,
            change_request_url: None,
            base_commit_sha: sha('0'),
            prompt: "Add feature X".to_owned(),
            verify_command: Vec::new(),
            status: RunStatus::Running,
            limits: RunLimits::default(),
            transitions_count: 0,
            active_seconds: 0,
            cost_usd: CostUsd::ZERO,
            created_at: now,
            updated_at: now,
            wall_clock_deadline_at: now + chrono::Duration::hours(1),
        };
        let first_task = WorkflowTask {
            id: TaskId::new(),
            run_id,
            state_name: StateName::parse(start_state).unwrap(),
            visit_index: 1,
            status: TaskStatus::Ready,
            idempotency_policy: IdempotencyPolicy::SafeToRepeat,
            input_revision_id: Some(impl_rev.id),
            output_revision_id: None,
            input_json: serde_json::json!({}),
            output_json: None,
            lease_owner: None,
            lease_epoch: LeaseEpoch::ZERO,
            lease_expires_at: None,
            next_run_at: None,
            created_at: now,
            updated_at: now,
        };
        let mut visits = BTreeMap::new();
        visits.insert(start_state.to_owned(), 1);
        let mut revisions = BTreeMap::new();
        revisions.insert(impl_rev.id, impl_rev);
        Self {
            state: Mutex::new(LoopState {
                run,
                ready: VecDeque::from([first_task]),
                visits,
                revisions,
                artifacts: vec![plan_artifact],
                failed_error: None,
                completed_outputs: Vec::new(),
            }),
        }
    }
}

impl StubRunQueryStore for InMemoryLoopStore {}

#[async_trait]
impl StubRunWorkerStore for InMemoryLoopStore {
    async fn claim_next_task(
        &self,
        worker_id: &WorkerId,
        _lease_ttl: Duration,
        _now: DateTime<Utc>,
    ) -> Result<Option<ClaimedTask>, RunStoreError> {
        let mut s = self.state.lock().unwrap();
        let Some(mut task) = s.ready.pop_front() else {
            return Ok(None);
        };
        task.status = TaskStatus::Running;
        task.lease_owner = Some(worker_id.clone());
        let input_revision = task
            .input_revision_id
            .and_then(|id| s.revisions.get(&id).cloned());
        Ok(Some(ClaimedTask {
            tenant_id: s.run.tenant_id,
            run: s.run.clone(),
            task,
            input_revision,
            lease_owner: worker_id.clone(),
            lease_epoch: LeaseEpoch::ZERO,
        }))
    }

    async fn renew_lease(
        &self,
        _: &crate::ports::LeaseFence,
        _: Duration,
    ) -> Result<(), RunStoreError> {
        Ok(())
    }

    async fn record_attempt_started(
        &self,
        fence: &crate::ports::LeaseFence,
        external_id: &ExternalExecutionId,
        _kind: crate::model::AttemptKind,
        started_at: DateTime<Utc>,
    ) -> Result<TaskAttempt, RunStoreError> {
        Ok(TaskAttempt {
            id: AttemptId::new(),
            task_id: fence.task_id,
            attempt_number: 1,
            retry_attempt_number: 1,
            external_execution_id: external_id.clone(),
            status: AttemptStatus::Running,
            exit_code: None,
            cost_usd: None,
            error_kind: None,
            started_at,
            finished_at: None,
        })
    }

    async fn record_attempt_spend(
        &self,
        _: AttemptId,
        _: CostUsd,
        _: &[(uuid::Uuid, CostUsd)],
        _: DateTime<Utc>,
    ) -> Result<(), RunStoreError> {
        Ok(())
    }

    async fn record_attempt_finished(
        &self,
        _: FinishAttemptRequest,
        _: DateTime<Utc>,
    ) -> Result<(), RunStoreError> {
        Ok(())
    }

    async fn complete_task_fenced(
        &self,
        transition: CompleteTaskTransition,
        now: DateTime<Utc>,
    ) -> Result<(), RunStoreError> {
        let mut s = self.state.lock().unwrap();
        s.completed_outputs.push(transition.output_json);
        let run_id = s.run.id;
        for a in transition.artifacts {
            s.artifacts
                .push(a.into_artifact(run_id, transition.fence.task_id, now));
        }
        let prev_rev_id = s.revisions.keys().last().copied();
        let out_rev_id = transition.output_revision.map(|new_rev| {
            let id = RevisionId::new();
            s.revisions.insert(
                id,
                WorkspaceRevision {
                    id,
                    run_id,
                    repo_url: new_rev.repo_url,
                    base_commit_sha: new_rev.base_commit_sha,
                    revision_ref: new_rev.revision_ref,
                    parent_revision_id: new_rev.parent_revision_id,
                    created_by_task_id: Some(transition.fence.task_id),
                    created_at: now,
                },
            );
            id
        });
        match transition.next {
            NextRunAction::ScheduleTask {
                state_name,
                idempotency_policy,
                input_json,
                use_output_revision,
            } => {
                let visit = s
                    .visits
                    .entry(state_name.as_str().to_owned())
                    .and_modify(|v| *v += 1)
                    .or_insert(1);
                let visit_index = *visit;
                let input_revision_id = if use_output_revision {
                    out_rev_id.or(prev_rev_id)
                } else {
                    prev_rev_id
                };
                s.ready.push_back(WorkflowTask {
                    id: TaskId::new(),
                    run_id,
                    state_name,
                    visit_index,
                    status: TaskStatus::Ready,
                    idempotency_policy,
                    input_revision_id,
                    output_revision_id: None,
                    input_json,
                    output_json: None,
                    lease_owner: None,
                    lease_epoch: LeaseEpoch::ZERO,
                    lease_expires_at: None,
                    next_run_at: None,
                    created_at: now,
                    updated_at: now,
                });
            }
            NextRunAction::FinishRun { status } => {
                s.run.status = status;
            }
            NextRunAction::WaitForApproval { .. } => unreachable!(),
        }
        Ok(())
    }

    async fn fail_task_fenced(
        &self,
        transition: FailTaskTransition,
        _: DateTime<Utc>,
    ) -> Result<(), RunStoreError> {
        let mut s = self.state.lock().unwrap();
        s.run.status = RunStatus::Failed {
            error_code: transition.error_code.clone(),
            message: transition.message.as_str().to_owned(),
        };
        s.failed_error = Some((
            transition.error_code,
            transition.message.as_str().to_owned(),
        ));
        Ok(())
    }
}

#[async_trait]
impl StubArtifactStore for InMemoryLoopStore {
    async fn list_artifact_summaries(
        &self,
        _: &AuthContext,
        _: RunId,
    ) -> Result<Vec<ArtifactSummary>, RunStoreError> {
        let s = self.state.lock().unwrap();
        Ok(s.artifacts
            .iter()
            .map(|a| ArtifactSummary {
                id: a.id,
                run_id: a.run_id,
                task_id: a.task_id,
                logical_path: a.logical_path.clone(),
                content_type: a.content_type.clone(),
                sha256: a.sha256.clone(),
                size_bytes: u64::try_from(a.body.len()).unwrap(),
                created_at: a.created_at,
            })
            .collect())
    }

    async fn get_artifact(
        &self,
        _: &AuthContext,
        id: ArtifactId,
    ) -> Result<Artifact, RunStoreError> {
        let s = self.state.lock().unwrap();
        s.artifacts
            .iter()
            .find(|a| a.id == id)
            .cloned()
            .ok_or(RunStoreError::ArtifactNotFound(id))
    }
}
