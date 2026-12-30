mod store;

use store::InMemoryLoopStore;

use crate::error::{HarnessError, RunStoreError};
use crate::identity::AuthContext;
use crate::ids::{
    ArtifactId, AttemptId, ExternalExecutionId, LeaseEpoch, RelativeArtifactPath, RevisionId,
    RunId, Sha256Hex, StateName, TaskId, WorkerId,
};
use crate::model::{
    Artifact, ArtifactSummary, AttemptStatus, ClaimedTask, CostUsd, HarnessCommand, HarnessRequest,
    IdempotencyPolicy, RunLimits, RunStatus, TaskAttempt, TaskOutcome, TaskStatus, WorkflowRun,
    WorkflowTask, WorkspaceRevision,
};
use crate::ports::{
    CompleteTaskTransition, FailTaskTransition, FailureMessage, FinishAttemptRequest,
    HarnessRunner, NextRunAction,
};
use crate::test_support::{FixedClock, StubArtifactStore, StubRunQueryStore, StubRunWorkerStore};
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
        _: crate::model::OutputSink,
        _: crate::trace::TraceSink,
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
        Arc::new(crate::events::BroadcastEventBus::default()),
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
        Arc::new(crate::events::BroadcastEventBus::default()),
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

#[tokio::test]
async fn pass_choice_choice_preserves_fields_through_worker_loop() {
    let yaml = "version: \"1\"\nname: fwd\nstart_at: Seed\nstates:\n  Seed:\n    type: pass\n    result:\n      mode: a\n      target: b\n    next: ChooseMode\n  ChooseMode:\n    type: choice\n    choices:\n      - condition:\n          string_equals:\n            variable: $.mode\n            value: a\n        next: ChooseTarget\n    default: Done\n  ChooseTarget:\n    type: choice\n    choices:\n      - condition:\n          string_equals:\n            variable: $.target\n            value: b\n        next: Done\n    default: Failed\n  Done:\n    type: succeed\n  Failed:\n    type: fail\n    error_code: NoTarget\n    cause: target missing\n";
    let now = Utc::now();
    let store = Arc::new(InMemoryLoopStore::with_workflow(yaml, "Seed", now));
    let harness = Arc::new(VerifyFixHarness {
        fail_verify_times: Mutex::new(0),
        fix_inputs_seen: Mutex::new(Vec::new()),
    });
    let worker = Worker::new(
        WorkerConfig::default_for(WorkerId::parse("w-choice").unwrap()),
        store.clone(),
        store.clone(),
        harness,
        Arc::new(FixedClock(now)),
        Arc::new(crate::events::BroadcastEventBus::default()),
    );

    // Seed -> ChooseMode -> ChooseTarget -> Done (4 steps)
    for _ in 0..4 {
        assert!(worker.step_once(CancellationToken::new()).await.unwrap());
    }
    assert!(!worker.step_once(CancellationToken::new()).await.unwrap());

    let s = store.state.lock().unwrap();
    assert_eq!(s.run.status, RunStatus::Succeeded);
    assert_eq!(s.failed_error, None);
    assert_eq!(s.visits.get("Seed"), Some(&1));
    assert_eq!(s.visits.get("ChooseMode"), Some(&1));
    assert_eq!(s.visits.get("ChooseTarget"), Some(&1));
    assert_eq!(s.visits.get("Done"), Some(&1));
    assert_eq!(s.visits.get("Failed"), None);
    assert_eq!(
        s.completed_outputs[1],
        serde_json::json!({ "chosen": "ChooseTarget" })
    );
    assert_eq!(
        s.completed_outputs[2],
        serde_json::json!({ "chosen": "Done" })
    );
}
