#![allow(dead_code)]

use std::sync::Arc;

use async_trait::async_trait;
use factory_core::error::RunStoreError;
use factory_core::identity::AuthContext;
use factory_core::ids::{RunId, Sha256Hex};
use factory_core::model::{
    ApprovalRequest, RunEvent, RunSummary, TaskAttempt, WorkflowRun, WorkflowTask,
};
use factory_core::ports::{ApprovalDecisionAccess, RunListCursor, RunQueryStore};
use factory_store_pg::PgStore;
use tokio::sync::Notify;

/// Wrapper around `PgStore` that pauses the first `get_run` until notified,
/// for deterministic shutdown tests. Later `get_run` calls (a handler may
/// fetch the run more than once) pass through: the pause models one slow
/// in-flight request, not a stuck store.
pub struct DelayStore {
    pub inner: Arc<PgStore>,
    pub entered: Arc<Notify>,
    pub release: Arc<Notify>,
    pub delay_pending: std::sync::atomic::AtomicBool,
}

#[async_trait]
impl RunQueryStore for DelayStore {
    async fn approval_decision_access(
        &self,
        auth: &AuthContext,
        run_id: RunId,
    ) -> Result<ApprovalDecisionAccess, RunStoreError> {
        self.inner.approval_decision_access(auth, run_id).await
    }

    async fn get_run(
        &self,
        auth: &AuthContext,
        run_id: RunId,
    ) -> Result<WorkflowRun, RunStoreError> {
        if self
            .delay_pending
            .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            self.entered.notify_one();
            self.release.notified().await;
        }
        self.inner.get_run(auth, run_id).await
    }

    async fn list_runs(
        &self,
        auth: &AuthContext,
        limit: u32,
        after: Option<RunListCursor>,
    ) -> Result<Vec<WorkflowRun>, RunStoreError> {
        self.inner.list_runs(auth, limit, after).await
    }

    async fn list_workflow_runs(
        &self,
        auth: &AuthContext,
        workflow_id: factory_core::ids::WorkflowId,
        limit: u32,
        after: Option<RunListCursor>,
    ) -> Result<Vec<WorkflowRun>, RunStoreError> {
        self.inner
            .list_workflow_runs(auth, workflow_id, limit, after)
            .await
    }

    async fn list_runs_by_workflow_sha(
        &self,
        auth: &AuthContext,
        workflow_sha256: &Sha256Hex,
        limit: u32,
    ) -> Result<Vec<RunSummary>, RunStoreError> {
        self.inner
            .list_runs_by_workflow_sha(auth, workflow_sha256, limit)
            .await
    }

    async fn list_inline_snapshots(
        &self,
        auth: &AuthContext,
        limit: u32,
    ) -> Result<Vec<factory_core::model::InlineWorkflowSnapshot>, RunStoreError> {
        self.inner.list_inline_snapshots(auth, limit).await
    }

    async fn list_tasks(
        &self,
        auth: &AuthContext,
        run_id: RunId,
    ) -> Result<Vec<WorkflowTask>, RunStoreError> {
        self.inner.list_tasks(auth, run_id).await
    }

    async fn list_attempts(
        &self,
        auth: &AuthContext,
        run_id: RunId,
    ) -> Result<Vec<TaskAttempt>, RunStoreError> {
        self.inner.list_attempts(auth, run_id).await
    }

    async fn get_latest_approval(
        &self,
        auth: &AuthContext,
        run_id: RunId,
    ) -> Result<Option<ApprovalRequest>, RunStoreError> {
        self.inner.get_latest_approval(auth, run_id).await
    }

    async fn list_events(
        &self,
        auth: &AuthContext,
        run_id: RunId,
        after_seq: i64,
        limit: u32,
    ) -> Result<Vec<RunEvent>, RunStoreError> {
        self.inner.list_events(auth, run_id, after_seq, limit).await
    }

    async fn list_recent_events(
        &self,
        auth: &AuthContext,
        run_id: RunId,
        limit: u32,
    ) -> Result<Vec<RunEvent>, RunStoreError> {
        self.inner.list_recent_events(auth, run_id, limit).await
    }

    async fn list_task_output(
        &self,
        auth: &AuthContext,
        run_id: RunId,
        after_seq: i64,
        limit: u32,
    ) -> Result<Vec<factory_core::model::LiveOutputChunk>, RunStoreError> {
        self.inner
            .list_task_output(auth, run_id, after_seq, limit)
            .await
    }
}
