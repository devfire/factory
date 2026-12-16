use super::*;
use crate::error::HarnessError;
use crate::fake_store::FakeStore;
use crate::ids::{ExternalExecutionId, IdempotencyKey};
use crate::model::{
    ApprovalDecision, ApprovalStatus, CreateRunRequest, ExternalExecutionState, HarnessCommand,
    HarnessRequest, RunLimits, RunStatus, TaskOutcome, TaskStatus,
};
use async_trait::async_trait;
use chrono::{Duration as ChronoDuration, TimeZone, Utc};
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
    let clock = Arc::new(FixedClock(
        Utc.with_ymd_and_hms(2026, 12, 15, 12, 0, 0).unwrap(),
    ));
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
                workflow_yaml: factory_dsl::default_walking_skeleton_yaml().to_owned(),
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
    assert!(matches!(
        run_waiting.status,
        RunStatus::WaitingApproval { .. }
    ));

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
        workflow_yaml: factory_dsl::default_walking_skeleton_yaml().to_owned(),
        repo_url: "/repo".to_owned(),
        base_commit_sha: "abc".to_owned(),
        prompt: "Do A".to_owned(),
        verify_command: vec![],
        model: None,
        limits: RunLimits::default(),
    };
    let r1 = store
        .create_run_idempotent("alice", &key, &req1, now)
        .await
        .unwrap();
    let r2 = store
        .create_run_idempotent("alice", &key, &req1, now)
        .await
        .unwrap();
    assert!(matches!(r1, crate::model::IdempotentOutcome::Created(_)));
    assert!(matches!(r2, crate::model::IdempotentOutcome::Replayed(_)));
    assert_eq!(r1.into_inner().id, r2.into_inner().id);

    let mut req2 = req1;
    req2.prompt = "Do B".to_owned();
    let err = store
        .create_run_idempotent("alice", &key, &req2, now)
        .await
        .unwrap_err();
    assert!(matches!(err, StoreError::IdempotencyConflict { .. }));
}

#[tokio::test]
async fn transient_timeout_schedules_durable_retry_and_sweep_promotes() {
    struct FailOnceHarness(std::sync::atomic::AtomicBool);
    #[async_trait]
    impl HarnessRunner for FailOnceHarness {
        async fn execute(
            &self,
            req: HarnessRequest,
            _: Instant,
            _: CancellationToken,
        ) -> Result<TaskOutcome, HarnessError> {
            if !self.0.swap(true, std::sync::atomic::Ordering::SeqCst) {
                return Err(HarnessError::Timeout);
            }
            let collected = req
                .expected_output_artifacts
                .into_iter()
                .map(|p| (p, b"# Plan".to_vec()))
                .collect();
            Ok(TaskOutcome {
                exit_code: 0,
                stdout: String::new(),
                stderr: String::new(),
                cost_usd: Some(0.1),
                structured_output: None,
                collected_artifacts: collected,
                output_revision_ref: None,
                output_commit_sha: None,
            })
        }
        async fn inspect(
            &self,
            _: &ExternalExecutionId,
        ) -> Result<Option<ExternalExecutionState>, HarnessError> {
            Ok(None)
        }
        async fn cleanup(&self, _: &ExternalExecutionId) -> Result<(), HarnessError> {
            Ok(())
        }
        async fn list_managed(&self) -> Result<Vec<ExternalExecutionState>, HarnessError> {
            Ok(vec![])
        }
    }

    let policy = RetryPolicy::default();
    assert!(policy.backoff_with_unit_jitter(10, 1.0) <= policy.max_interval);

    let store = Arc::new(FakeStore::new());
    let t0 = Utc.with_ymd_and_hms(2026, 12, 15, 12, 0, 0).unwrap();
    let clock_state = Arc::new(Mutex::new(t0));
    struct MovableClock(Arc<Mutex<chrono::DateTime<Utc>>>);
    impl Clock for MovableClock {
        fn now(&self) -> chrono::DateTime<Utc> {
            *self.0.lock().unwrap()
        }
    }
    let clock = Arc::new(MovableClock(Arc::clone(&clock_state)));
    let worker = Worker::new(
        WorkerConfig::default_for(WorkerId::parse("w-retry").unwrap()),
        store.clone(),
        store.clone(),
        Arc::new(FailOnceHarness(std::sync::atomic::AtomicBool::new(false))),
        clock,
    );
    let run = store
        .create_run_idempotent(
            "test-principal",
            &IdempotencyKey::parse("retry-run").unwrap(),
            &CreateRunRequest {
                workflow_name: "w".to_owned(),
                workflow_yaml: factory_dsl::default_walking_skeleton_yaml().to_owned(),
                repo_url: "/r".to_owned(),
                base_commit_sha: "abc".to_owned(),
                prompt: "p".to_owned(),
                verify_command: vec![],
                model: None,
                limits: RunLimits::default(),
            },
            t0,
        )
        .await
        .unwrap()
        .into_inner();

    assert!(worker.step_once(CancellationToken::new()).await.unwrap());
    assert_eq!(
        store.list_tasks(run.id).await.unwrap()[0].status,
        TaskStatus::RetryScheduled
    );

    *clock_state.lock().unwrap() = t0 + ChronoDuration::seconds(120);
    assert_eq!(worker.sweep_once().await.unwrap().promoted_retries, 1);
    assert!(worker.step_once(CancellationToken::new()).await.unwrap());
    assert!(matches!(
        store.get_run(run.id).await.unwrap().status,
        RunStatus::WaitingApproval { .. }
    ));
}
