use crate::error::{HarnessError, StoreError};
use crate::identity::AuthContext;
use crate::ids::{
    ArtifactId, AttemptId, ExternalExecutionId, LeaseEpoch, RelativeArtifactPath, RevisionId,
    RunId, Sha256Hex, StateName, TaskId, WorkerId,
};
use crate::model::{
    Artifact, ArtifactSummary, AttemptErrorKind, AttemptStatus, ClaimedTask, CostUsd,
    HarnessCommand, HarnessRequest, IdempotencyPolicy, RunLimits, RunStatus, TaskAttempt,
    TaskOutcome, TaskStatus, WorkflowRun, WorkflowTask, WorkspaceRevision,
};
use crate::ports::{
    CompleteTaskTransition, FailTaskTransition, FailureMessage, HarnessRunner, NextRunAction,
};
use crate::test_support::{FixedClock, StubArtifactStore, StubRunStore};
use crate::worker::{Worker, WorkerConfig};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

fn sha(digit: char) -> crate::ids::CommitSha {
    crate::ids::CommitSha::parse(&digit.to_string().repeat(40)).unwrap()
}
const PLAN_REVIEW_LOOP_YAML: &str = include_str!("../../../../examples/plan-review-loop.yaml");

struct LoopState {
    run: WorkflowRun,
    ready: VecDeque<WorkflowTask>,
    visits: BTreeMap<String, u32>,
    revisions: BTreeMap<RevisionId, WorkspaceRevision>,
    artifacts: Vec<Artifact>,
    failed_error: Option<(String, String)>,
}

struct InMemoryLoopStore {
    state: Mutex<LoopState>,
}

impl InMemoryLoopStore {
    fn new(start_state: &str, now: DateTime<Utc>) -> Self {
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
            workflow_yaml: PLAN_REVIEW_LOOP_YAML.to_owned(),
            workflow_sha256: Sha256Hex::digest_bytes(PLAN_REVIEW_LOOP_YAML.as_bytes()),
            repo_url: impl_rev.repo_url.clone(),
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
            }),
        }
    }
}

#[async_trait]
impl StubRunStore for InMemoryLoopStore {
    async fn claim_next_task(
        &self,
        worker_id: &WorkerId,
        _lease_ttl: Duration,
        _now: DateTime<Utc>,
    ) -> Result<Option<ClaimedTask>, StoreError> {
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
        _: TaskId,
        _: &WorkerId,
        _: LeaseEpoch,
        _: Duration,
        _: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        Ok(())
    }

    async fn record_attempt_started(
        &self,
        task_id: TaskId,
        _: &WorkerId,
        _: LeaseEpoch,
        external_id: &ExternalExecutionId,
        started_at: DateTime<Utc>,
    ) -> Result<TaskAttempt, StoreError> {
        Ok(TaskAttempt {
            id: AttemptId::new(),
            task_id,
            attempt_number: 1,
            external_execution_id: external_id.clone(),
            status: AttemptStatus::Running,
            exit_code: None,
            cost_usd: None,
            error_kind: None,
            started_at,
            finished_at: None,
        })
    }

    async fn record_attempt_finished(
        &self,
        _: AttemptId,
        _: TaskId,
        _: &WorkerId,
        _: LeaseEpoch,
        _: AttemptStatus,
        _: Option<i32>,
        _: Option<CostUsd>,
        _: Option<AttemptErrorKind>,
        _: Option<uuid::Uuid>,
        _: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        Ok(())
    }

    async fn complete_task_fenced(
        &self,
        transition: CompleteTaskTransition,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        let mut s = self.state.lock().unwrap();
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
    ) -> Result<(), StoreError> {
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
    ) -> Result<Vec<ArtifactSummary>, StoreError> {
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

    async fn get_artifact(&self, _: &AuthContext, id: ArtifactId) -> Result<Artifact, StoreError> {
        let s = self.state.lock().unwrap();
        s.artifacts
            .iter()
            .find(|a| a.id == id)
            .cloned()
            .ok_or(StoreError::ArtifactNotFound(id))
    }
}

struct VerifyFixHarness {
    fail_verify_times: Mutex<usize>,
    fix_inputs_seen: Mutex<Vec<(String, serde_json::Value)>>,
}

#[async_trait]
impl HarnessRunner for VerifyFixHarness {
    async fn execute(
        &self,
        req: HarnessRequest,
        _: Instant,
        _: CancellationToken,
    ) -> Result<TaskOutcome, HarnessError> {
        match req.command {
            HarnessCommand::Command { argv, .. }
                if argv.first().map(String::as_str) == Some("python3") =>
            {
                let mut remaining = self.fail_verify_times.lock().unwrap();
                if *remaining > 0 {
                    *remaining -= 1;
                    return Ok(TaskOutcome {
                        exit_code: 1,
                        stdout: "test_foo ... FAIL\n".to_owned(),
                        stderr: "noise\n".repeat(1_000) + "AssertionError: expected 42, got 0\n",
                        cost_usd: None,
                        structured_output: None,
                        collected_artifacts: Vec::new(),
                        published_revision: None,
                        change_request_url: None,
                        llm_provider_costs: Vec::new(),
                        llm_provider_id: None,
                    });
                }
                Ok(TaskOutcome {
                    exit_code: 0,
                    stdout: "Ran 18 tests - OK\n".to_owned(),
                    stderr: String::new(),
                    cost_usd: None,
                    structured_output: None,
                    collected_artifacts: Vec::new(),
                    published_revision: None,
                    change_request_url: None,
                    llm_provider_costs: Vec::new(),
                    llm_provider_id: None,
                })
            }
            HarnessCommand::OmpYolo { .. } => {
                let (_, report_bytes) = req
                    .input_files
                    .iter()
                    .find(|(p, _)| p.as_str() == "verify-failure.json")
                    .expect("ImplementFix must receive /in/verify-failure.json");
                let report: serde_json::Value = serde_json::from_slice(report_bytes).unwrap();
                self.fix_inputs_seen
                    .lock()
                    .unwrap()
                    .push((req.input_ref.clone().unwrap_or_default(), report));
                Ok(TaskOutcome {
                    exit_code: 0,
                    stdout: "fixed".to_owned(),
                    stderr: String::new(),
                    cost_usd: Some(CostUsd::try_from_micros(10_000).unwrap()),
                    structured_output: None,
                    collected_artifacts: Vec::new(),
                    published_revision: req.publish_revision_ref.map(|revision_ref| {
                        crate::model::PublishedRevision {
                            revision_ref,
                            commit: sha('1'),
                        }
                    }),
                    change_request_url: None,
                    llm_provider_costs: Vec::new(),
                    llm_provider_id: None,
                })
            }
            HarnessCommand::Command { .. } | HarnessCommand::GitPublish => Ok(TaskOutcome {
                exit_code: 0,
                stdout: String::new(),
                stderr: String::new(),
                cost_usd: None,
                structured_output: None,
                collected_artifacts: Vec::new(),
                published_revision: req.publish_revision_ref.map(|revision_ref| {
                    crate::model::PublishedRevision {
                        revision_ref,
                        commit: sha('1'),
                    }
                }),
                change_request_url: None,
                llm_provider_costs: Vec::new(),
                llm_provider_id: None,
            }),
        }
    }
}

#[tokio::test]
async fn verify_failure_routes_to_implement_fix_then_passes_and_publishes() {
    let now = Utc::now();
    let store = Arc::new(InMemoryLoopStore::new("Verify", now));
    let harness = Arc::new(VerifyFixHarness {
        fail_verify_times: Mutex::new(1),
        fix_inputs_seen: Mutex::new(Vec::new()),
    });
    let worker = Worker::new(
        WorkerConfig::default_for(WorkerId::parse("w-loop").unwrap()),
        store.clone(),
        store.clone(),
        harness.clone(),
        Arc::new(FixedClock(now)),
    );

    // Verify (fail) -> VerifyDecide -> ImplementFix -> Verify (pass) -> Publish
    for _ in 0..5 {
        assert!(worker.step_once(CancellationToken::new()).await.unwrap());
    }
    assert!(!worker.step_once(CancellationToken::new()).await.unwrap());

    let s = store.state.lock().unwrap();
    assert_eq!(s.run.status, RunStatus::Succeeded);
    assert_eq!(s.visits.get("Verify"), Some(&2));
    assert_eq!(s.visits.get("ImplementFix"), Some(&1));
    assert_eq!(s.visits.get("Publish"), Some(&1));

    let seen = harness.fix_inputs_seen.lock().unwrap();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].0, "refs/factory/runs/r/implement");
    assert_eq!(seen[0].1["error_code"], "VerificationFailed");
    assert_eq!(seen[0].1["command"]["env"]["PYTHONPATH"], "src");
    assert!(
        seen[0].1["stderr_excerpt"]
            .as_str()
            .unwrap()
            .contains("AssertionError: expected 42, got 0")
    );
    // The message is bounded; the whole stderr stays downloadable.
    assert!(seen[0].1["message"].as_str().unwrap().len() <= FailureMessage::MAX_BYTES);
    assert!(
        s.artifacts
            .iter()
            .any(|a| { a.logical_path.as_str().ends_with(".stderr.log") && a.body.len() > 6_000 })
    );
}

#[tokio::test]
async fn repeated_verify_failures_exhaust_budget_and_fail_cleanly() {
    let now = Utc::now();
    let store = Arc::new(InMemoryLoopStore::new("Verify", now));
    let harness = Arc::new(VerifyFixHarness {
        fail_verify_times: Mutex::new(10),
        fix_inputs_seen: Mutex::new(Vec::new()),
    });
    let worker = Worker::new(
        WorkerConfig::default_for(WorkerId::parse("w-loop").unwrap()),
        store.clone(),
        store.clone(),
        harness,
        Arc::new(FixedClock(now)),
    );

    // 3x Verify fail + 3x VerifyDecide + 2x ImplementFix + 1x VerificationExhausted = 9 steps
    for _ in 0..9 {
        assert!(worker.step_once(CancellationToken::new()).await.unwrap());
    }
    assert!(!worker.step_once(CancellationToken::new()).await.unwrap());

    let s = store.state.lock().unwrap();
    assert!(matches!(s.run.status, RunStatus::Failed { .. }));
    assert_eq!(
        s.failed_error.as_ref().map(|(code, _)| code.as_str()),
        Some("VerificationLoopsExhausted")
    );
    assert_eq!(s.visits.get("Verify"), Some(&3));
    assert_eq!(s.visits.get("ImplementFix"), Some(&2));
}
