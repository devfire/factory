#![allow(clippy::unwrap_used)]

use async_trait::async_trait;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use factory_core::error::{HarnessError, HarnessErrorKind};
use factory_core::model::{
    CostUsd, CreateRunRequest, HarnessCommand, HarnessRequest, RunLimits, RunWorkflowSource,
    TaskOutcome,
};
use factory_core::ports::{Clock, HarnessRunner, RunWorkerStore};
use factory_store_pg::PgStore;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

pub struct MovableClock(Arc<Mutex<DateTime<Utc>>>);
impl MovableClock {
    pub fn at(ts: DateTime<Utc>) -> (Arc<Self>, Arc<Mutex<DateTime<Utc>>>) {
        let cell = Arc::new(Mutex::new(ts));
        (Arc::new(Self(Arc::clone(&cell))), cell)
    }
}
impl Clock for MovableClock {
    fn now(&self) -> DateTime<Utc> {
        *self.0.lock().unwrap()
    }
}

pub enum StubMode {
    Succeed,
    FailOnceTimeout(AtomicBool),
    ExitCode(i32),
    ExpireLeaseOnce {
        fired: AtomicBool,
        store: Arc<PgStore>,
        clock_cell: Arc<Mutex<DateTime<Utc>>>,
    },
    Budgeted {
        cost_usd: CostUsd,
        advance_secs: i64,
        clock_cell: Arc<Mutex<DateTime<Utc>>>,
    },
}

pub struct StubHarness {
    mode: StubMode,
    pub seen_prompts: Mutex<Vec<String>>,
}

impl StubHarness {
    pub fn new(mode: StubMode) -> Self {
        Self {
            mode,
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
        _output: factory_core::model::OutputSink,
        _trace: factory_core::trace::TraceSink,
    ) -> Result<TaskOutcome, HarnessError> {
        if let HarnessCommand::OmpYolo { ref prompt, .. } = req.command {
            self.seen_prompts.lock().unwrap().push(prompt.clone());
        }
        let mut cost_usd = CostUsd::try_from_micros(100_000).unwrap();
        let exit_code = match &self.mode {
            StubMode::Succeed => 0,
            StubMode::FailOnceTimeout(failed) => {
                if !failed.swap(true, Ordering::SeqCst) {
                    return Err(HarnessError::new(HarnessErrorKind::Timeout)
                        .with_observed_cost(Some(CostUsd::try_from_micros(40_000).unwrap())));
                }
                0
            }
            StubMode::ExitCode(code) => *code,
            StubMode::ExpireLeaseOnce {
                fired,
                store,
                clock_cell,
            } => {
                if !fired.swap(true, Ordering::SeqCst) {
                    let expired_at = {
                        let mut ts = clock_cell.lock().unwrap();
                        *ts += ChronoDuration::seconds(120);
                        *ts
                    };
                    crate::common::expire_leases(store).await;
                    let report = store.sweep_maintenance(expired_at, 50).await.unwrap();
                    assert_eq!(report.reclaimed_ready, 1);
                }
                0
            }
            StubMode::Budgeted {
                cost_usd: c,
                advance_secs,
                clock_cell,
            } => {
                cost_usd = *c;
                if *advance_secs > 0 {
                    *clock_cell.lock().unwrap() += ChronoDuration::seconds(*advance_secs);
                }
                0
            }
        };
        let collected_artifacts = req
            .expected_output_artifacts
            .into_iter()
            .map(|p| (p, b"# Plan v1\nDo the work".to_vec()))
            .collect();
        Ok(TaskOutcome {
            exit_code,
            stdout: "ok".to_owned(),
            stderr: if exit_code == 0 {
                String::new()
            } else {
                "failed".to_owned()
            },
            cost_usd: Some(cost_usd),
            structured_output: None,
            collected_artifacts,
            change_request_url: None,
            published_revision: req.publish_revision_ref.map(|revision_ref| {
                factory_core::model::PublishedRevision {
                    revision_ref,
                    commit: factory_core::ids::CommitSha::parse(&"d".repeat(40)).unwrap(),
                }
            }),
            llm_provider_costs: Vec::new(),
            llm_provider_id: None,
        })
    }
}

pub fn base_req(workflow_name: &str, workflow_yaml: &str) -> CreateRunRequest {
    CreateRunRequest {
        workflow: RunWorkflowSource::Inline {
            workflow_name: workflow_name.to_owned(),
            workflow_yaml: workflow_yaml.to_owned(),
        },
        target: factory_core::model::RunTarget::Url("/tmp/repo".to_owned()),
        base_commit_sha: factory_core::ids::CommitSha::parse(
            "abc1234000000000000000000000000000000000",
        )
        .unwrap(),
        prompt: "Add a health endpoint".to_owned(),
        verify_command: vec!["cargo".to_owned(), "test".to_owned()],
        limits: RunLimits::default(),
        llm_provider_ids: vec![],
        mcp_server_ids: vec![],
    }
}
