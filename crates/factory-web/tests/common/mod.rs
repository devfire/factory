#![allow(clippy::unwrap_used, clippy::expect_used)]

use async_trait::async_trait;
use chrono::{DateTime, TimeZone, Utc};
use factory_api::ReadinessCheck;
use factory_api::auth::hash_session_token;
use factory_core::error::{RunStoreError, StoreError};
use factory_core::identity::{
    AuthContext, ExternalIdentity, IdentityStore, NewSession, SessionKind,
};
use factory_core::identity_memory::InMemoryIdentityStore;
use factory_core::ids::{ApprovalId, ArtifactId, IdempotencyKey, RunId, Sha256Hex};
use factory_core::model::{
    ApprovalDecision, ApprovalRequest, Artifact, ArtifactSummary, CreateRunRequest,
    IdempotentOutcome, RunEvent, RunSummary, TaskAttempt, WorkflowRun, WorkflowTask,
};
use factory_core::ports::{ArtifactStore, Clock, RunControlStore, RunQueryStore};
use uuid::Uuid;

pub struct FixedClock;
impl Clock for FixedClock {
    fn now(&self) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 12, 20, 12, 0, 0).unwrap()
    }
}

pub struct ReadyNow;
#[async_trait]
impl ReadinessCheck for ReadyNow {
    async fn check_ready(&self) -> Result<(), StoreError> {
        Ok(())
    }
}

/// Minimal tenant-scoped in-memory fake for run/task/event/artifact reads.
pub struct FixtureStore {
    pub run: WorkflowRun,
    pub task: WorkflowTask,
    pub events: Vec<RunEvent>,
    pub artifact: Artifact,
}

impl FixtureStore {
    fn check_tenant(&self, auth: &AuthContext) -> Result<(), RunStoreError> {
        if self.run.tenant_id == auth.tenant_id {
            Ok(())
        } else {
            Err(RunStoreError::RunNotFound(self.run.id))
        }
    }
}

#[async_trait]
impl RunControlStore for FixtureStore {
    async fn create_run_idempotent(
        &self,
        _: &AuthContext,
        _: &IdempotencyKey,
        _: &CreateRunRequest,
        _: DateTime<Utc>,
    ) -> Result<IdempotentOutcome<WorkflowRun>, RunStoreError> {
        unimplemented!()
    }

    async fn decide_approval_idempotent(
        &self,
        _: &AuthContext,
        _: &IdempotencyKey,
        _: RunId,
        _: ApprovalId,
        _: &ApprovalDecision,
        _: DateTime<Utc>,
    ) -> Result<IdempotentOutcome<ApprovalRequest>, RunStoreError> {
        unimplemented!()
    }

    async fn cancel_run_idempotent(
        &self,
        _: &AuthContext,
        _: &IdempotencyKey,
        _: RunId,
        _: DateTime<Utc>,
    ) -> Result<factory_core::ports::CancelRunOutcome, RunStoreError> {
        unimplemented!()
    }
}

#[async_trait]
impl RunQueryStore for FixtureStore {
    async fn approval_decision_access(
        &self,
        _auth: &AuthContext,
        _run_id: RunId,
    ) -> Result<factory_core::ports::ApprovalDecisionAccess, RunStoreError> {
        Ok(factory_core::ports::ApprovalDecisionAccess::MayDecide)
    }

    async fn get_run(
        &self,
        auth: &AuthContext,
        run_id: RunId,
    ) -> Result<WorkflowRun, RunStoreError> {
        self.check_tenant(auth)?;
        if run_id == self.run.id {
            Ok(self.run.clone())
        } else {
            Err(RunStoreError::RunNotFound(run_id))
        }
    }

    async fn list_runs(
        &self,
        auth: &AuthContext,
        _: u32,
        _: Option<factory_core::ports::RunListCursor>,
    ) -> Result<Vec<WorkflowRun>, RunStoreError> {
        Ok(if self.run.tenant_id == auth.tenant_id {
            vec![self.run.clone()]
        } else {
            Vec::new()
        })
    }

    async fn list_workflow_runs(
        &self,
        _: &AuthContext,
        _: factory_core::ids::WorkflowId,
        _: u32,
        _: Option<factory_core::ports::RunListCursor>,
    ) -> Result<Vec<WorkflowRun>, RunStoreError> {
        unimplemented!()
    }

    async fn list_runs_by_workflow_sha(
        &self,
        _: &AuthContext,
        _: &Sha256Hex,
        _: u32,
    ) -> Result<Vec<RunSummary>, RunStoreError> {
        unimplemented!()
    }

    async fn list_tasks(
        &self,
        auth: &AuthContext,
        run_id: RunId,
    ) -> Result<Vec<WorkflowTask>, RunStoreError> {
        self.check_tenant(auth)?;
        Ok(if run_id == self.run.id {
            vec![self.task.clone()]
        } else {
            Vec::new()
        })
    }

    async fn list_attempts(
        &self,
        auth: &AuthContext,
        run_id: RunId,
    ) -> Result<Vec<TaskAttempt>, RunStoreError> {
        self.check_tenant(auth)?;
        let _ = &run_id;
        Ok(Vec::new())
    }

    async fn get_latest_approval(
        &self,
        auth: &AuthContext,
        _: RunId,
    ) -> Result<Option<ApprovalRequest>, RunStoreError> {
        self.check_tenant(auth)?;
        Ok(None)
    }

    async fn list_events(
        &self,
        auth: &AuthContext,
        run_id: RunId,
        after_seq: i64,
        limit: u32,
    ) -> Result<Vec<RunEvent>, RunStoreError> {
        self.check_tenant(auth)?;
        if run_id != self.run.id {
            return Ok(Vec::new());
        }
        Ok(self
            .events
            .iter()
            .filter(|e| e.seq > after_seq)
            .take(usize::try_from(limit).unwrap_or(usize::MAX))
            .cloned()
            .collect())
    }

    async fn list_recent_events(
        &self,
        auth: &AuthContext,
        run_id: RunId,
        limit: u32,
    ) -> Result<Vec<RunEvent>, RunStoreError> {
        let mut events = self.list_events(auth, run_id, 0, u32::MAX).await?;
        let limit = usize::try_from(limit).unwrap_or(usize::MAX);
        Ok(events.split_off(events.len().saturating_sub(limit)))
    }

    async fn list_task_output(
        &self,
        _: &AuthContext,
        _: RunId,
        _: i64,
        _: u32,
    ) -> Result<Vec<factory_core::model::LiveOutputChunk>, RunStoreError> {
        // This fixture records no live output; stated explicitly now that
        // the port method is required.
        Ok(Vec::new())
    }
}

#[async_trait]
impl ArtifactStore for FixtureStore {
    async fn get_artifact(
        &self,
        auth: &AuthContext,
        artifact_id: ArtifactId,
    ) -> Result<Artifact, RunStoreError> {
        self.check_tenant(auth)?;
        if artifact_id == self.artifact.id {
            Ok(self.artifact.clone())
        } else {
            Err(RunStoreError::ArtifactNotFound(artifact_id))
        }
    }
    async fn list_artifact_summaries(
        &self,
        auth: &AuthContext,
        run_id: RunId,
    ) -> Result<Vec<ArtifactSummary>, RunStoreError> {
        self.check_tenant(auth)?;
        Ok(if run_id == self.run.id {
            vec![ArtifactSummary {
                id: self.artifact.id,
                run_id: self.artifact.run_id,
                task_id: self.artifact.task_id,
                logical_path: self.artifact.logical_path.clone(),
                content_type: self.artifact.content_type.clone(),
                sha256: self.artifact.sha256.clone(),
                size_bytes: u64::try_from(self.artifact.body.len()).unwrap(),
                created_at: self.artifact.created_at,
            }]
        } else {
            Vec::new()
        })
    }
}

pub async fn seed_user(
    store: &InMemoryIdentityStore,
    subject: &str,
    login: &str,
    cli_token: &str,
    browser_token: &str,
) -> Uuid {
    let now = FixedClock.now();
    let outcome = store
        .sync_login(
            "github",
            &ExternalIdentity {
                subject: subject.to_owned(),
                login: login.to_owned(),
                email: None,
            },
            &[],
            now,
        )
        .await
        .unwrap();
    for (raw, kind) in [
        (cli_token, SessionKind::Cli),
        (browser_token, SessionKind::Browser),
    ] {
        store
            .create_session(&NewSession {
                token_sha256: hash_session_token(raw),
                user_id: outcome.user_id,
                tenant_id: outcome.personal_tenant_id,
                kind,
                expires_at: now + chrono::Duration::days(30),
                created_at: now,
            })
            .await
            .unwrap();
    }
    outcome.personal_tenant_id
}
