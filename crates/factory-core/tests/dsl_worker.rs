use async_trait::async_trait;
use chrono::{TimeZone, Utc};
use factory_core::error::HarnessError;
use factory_core::fake_store::FakeStore;
use factory_core::ids::{ExternalExecutionId, IdempotencyKey, WorkerId};
use factory_core::model::{
    CreateRunRequest, ExternalExecutionState, HarnessRequest, RunLimits, RunStatus, TaskOutcome,
};
use factory_core::ports::{Clock, HarnessRunner, RunStore};
use factory_core::worker::{Worker, WorkerConfig};
use std::sync::Arc;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

struct FixedClock(chrono::DateTime<Utc>);
impl Clock for FixedClock {
    fn now(&self) -> chrono::DateTime<Utc> {
        self.0
    }
}

struct FailingCommandHarness;

#[async_trait]
impl HarnessRunner for FailingCommandHarness {
    async fn execute(
        &self,
        _req: HarnessRequest,
        _deadline: Instant,
        _cancel: CancellationToken,
    ) -> Result<TaskOutcome, HarnessError> {
        Ok(TaskOutcome {
            exit_code: 1,
            stdout: String::new(),
            stderr: "unit test failed".to_owned(),
            cost_usd: Some(0.01),
            structured_output: None,
            collected_artifacts: Vec::new(),
            output_revision_ref: None,
            output_commit_sha: None,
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
async fn custom_dsl_workflow_executes_pass_choice_catch_and_succeed() {
    let yaml = r#"
version: "1"
name: custom-routing
start_at: Seed
states:
  Seed:
    type: pass
    result:
      mode: fast
    next: Route
  Route:
    type: choice
    choices:
      - condition:
          string_equals:
            variable: $.mode
            value: fast
        next: RunCheck
    default: GiveUp
  RunCheck:
    type: task
    action:
      kind: command
      argv: ["false"]
      workspace: read_only
      network: disabled
    catch:
      - error_equals:
          - NonZeroExitCode
        next: Recovered
    next: GiveUp
  Recovered:
    type: succeed
  GiveUp:
    type: fail
    error_code: UnexpectedBranch
    cause: "should not have reached GiveUp"
"#;

    let store = Arc::new(FakeStore::new());
    let clock = Arc::new(FixedClock(Utc.with_ymd_and_hms(2026, 12, 16, 12, 0, 0).unwrap()));
    let worker = Worker::new(
        WorkerConfig::default_for(WorkerId::parse("w-dsl").unwrap()),
        store.clone(),
        store.clone(),
        Arc::new(FailingCommandHarness),
        clock.clone(),
    );

    let run = store
        .create_run_idempotent(
            "alice",
            &IdempotencyKey::parse("dsl-custom-1").unwrap(),
            &CreateRunRequest {
                workflow_name: "custom-routing".to_owned(),
                workflow_yaml: yaml.to_owned(),
                repo_url: "/tmp/repo".to_owned(),
                base_commit_sha: "abc1234".to_owned(),
                prompt: "test".to_owned(),
                verify_command: vec![],
                model: None,
                limits: RunLimits::default(),
            },
            clock.now(),
        )
        .await
        .unwrap()
        .into_inner();

    // Seed (Pass) -> Route (Choice) -> RunCheck (Task -> Catch NonZeroExitCode) -> Recovered (Succeed)
    for _ in 0..4 {
        assert!(worker.step_once(CancellationToken::new()).await.unwrap());
    }
    assert!(!worker.step_once(CancellationToken::new()).await.unwrap());

    let final_run = store.get_run(run.id).await.unwrap();
    assert_eq!(final_run.status, RunStatus::Succeeded);
}
