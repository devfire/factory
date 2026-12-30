//! Workflow runs: idempotent submission and tenant-scoped reads.

use std::sync::Arc;

use factory_core::identity::AuthContext;
use factory_core::ids::{IdempotencyKey, RunId, Sha256Hex, WorkflowId};
use factory_core::mcp::MAX_MCP_SERVERS_PER_SET;
use factory_core::model::{
    ApprovalRequest, CreateRunRequest, IdempotentOutcome, InlineWorkflowSnapshot, LiveOutputChunk,
    RunEvent, RunSummary, RunWorkflowSource, TaskAttempt, WorkflowRun, WorkflowTask,
};
use factory_core::ports::{
    Clock, MAX_RECENT_EVENTS_QUERY, RunControlStore, RunListCursor, RunQueryStore,
};

use crate::error::ApiError;

/// One page of a run's events.
pub struct EventPage {
    pub events: Vec<RunEvent>,
    /// Cursor for the next page.
    pub next_after_seq: i64,
    pub has_more: bool,
}

/// Rejects a negative event cursor.
pub fn validate_event_cursor(after_seq: i64) -> Result<i64, ApiError> {
    if after_seq < 0 {
        return Err(ApiError::unprocessable("after_seq must be >= 0"));
    }
    Ok(after_seq)
}

/// An inline workflow definition as recorded by the runs that used it.
pub struct WorkflowSnapshot {
    pub sha256: Sha256Hex,
    pub name: String,
    pub workflow_yaml: String,
    /// Newest first.
    pub runs: Vec<RunSummary>,
}

#[derive(Clone)]
pub struct RunService {
    control: Arc<dyn RunControlStore>,
    runs: Arc<dyn RunQueryStore>,
    clock: Arc<dyn Clock>,
}

impl RunService {
    #[must_use]
    pub fn new(
        control: Arc<dyn RunControlStore>,
        runs: Arc<dyn RunQueryStore>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            control,
            runs,
            clock,
        }
    }

    /// Creates a run under `(principal, key)`, or replays the earlier one.
    pub async fn create(
        &self,
        auth: &AuthContext,
        key: &IdempotencyKey,
        request: &CreateRunRequest,
    ) -> Result<IdempotentOutcome<WorkflowRun>, ApiError> {
        if request.mcp_server_ids.len() > MAX_MCP_SERVERS_PER_SET {
            return Err(ApiError::unprocessable(format!(
                "mcp_server_ids exceeds max {MAX_MCP_SERVERS_PER_SET}"
            )));
        }
        let attaches = !request.llm_provider_ids.is_empty() || !request.mcp_server_ids.is_empty();
        if attaches && !matches!(request.workflow, RunWorkflowSource::Inline { .. }) {
            return Err(ApiError::unprocessable(
                "llm_provider_ids/mcp_server_ids are only valid on inline runs",
            ));
        }
        // The attachments are not pre-validated here: the store validates
        // same-tenant / enabled / ≤1-per-kind inside the idempotent creation
        // transaction, after the replay lookup. A pre-check would break
        // idempotent retries (404) if a provider was deleted or disabled
        // after the original creation, and races with concurrent deletion.
        Ok(self
            .control
            .create_run_idempotent(auth, key, request, self.clock.now())
            .await?)
    }

    pub async fn get(&self, auth: &AuthContext, id: RunId) -> Result<WorkflowRun, ApiError> {
        Ok(self.runs.get_run(auth, id).await?)
    }

    /// Cancels an active run under `(principal, key)`, or replays the
    /// earlier cancellation. An already-cancelled run succeeds again;
    /// any other terminal status is a `409`. Only a fresh cancellation
    /// (not a replay) is counted.
    pub async fn cancel(
        &self,
        auth: &AuthContext,
        key: &IdempotencyKey,
        run_id: RunId,
    ) -> Result<WorkflowRun, ApiError> {
        let outcome = self
            .control
            .cancel_run_idempotent(auth, key, run_id, self.clock.now())
            .await?;
        if outcome.transitioned {
            metrics::counter!("factory_runs_cancelled_total").increment(1);
        }
        Ok(outcome.run)
    }

    pub async fn list(
        &self,
        auth: &AuthContext,
        limit: u32,
        after: Option<RunListCursor>,
    ) -> Result<Vec<WorkflowRun>, ApiError> {
        Ok(self.runs.list_runs(auth, limit, after).await?)
    }

    /// Newest runs started from one saved workflow; `404` if the tenant has
    /// no such workflow.
    pub async fn list_for_workflow(
        &self,
        auth: &AuthContext,
        workflow_id: WorkflowId,
        limit: u32,
        after: Option<RunListCursor>,
    ) -> Result<Vec<WorkflowRun>, ApiError> {
        Ok(self
            .runs
            .list_workflow_runs(auth, workflow_id, limit, after)
            .await?)
    }

    /// The newest `limit` runs of the definition hashed `sha256`, with the
    /// newest one's YAML. `404` when the tenant has no such run.
    pub async fn snapshot(
        &self,
        auth: &AuthContext,
        sha256: &str,
        limit: u32,
    ) -> Result<WorkflowSnapshot, ApiError> {
        let not_found = || ApiError::not_found("snapshot not found");
        let sha = Sha256Hex::parse(sha256).map_err(|_| not_found())?;
        let runs = self.list_by_workflow_sha(auth, &sha, limit).await?;
        let latest = runs.first().ok_or_else(not_found)?;
        let latest = self.get(auth, latest.id).await?;
        let name = factory_dsl::parse_and_validate_existing(&latest.workflow_yaml)
            .map_or(latest.workflow_name, |def| def.name);
        Ok(WorkflowSnapshot {
            sha256: sha,
            name,
            workflow_yaml: latest.workflow_yaml,
            runs,
        })
    }

    pub async fn list_summaries(
        &self,
        auth: &AuthContext,
        limit: u32,
    ) -> Result<Vec<RunSummary>, ApiError> {
        Ok(self.runs.list_run_summaries(auth, limit).await?)
    }

    /// Newest runs of one workflow definition.
    pub async fn list_by_workflow_sha(
        &self,
        auth: &AuthContext,
        sha: &Sha256Hex,
        limit: u32,
    ) -> Result<Vec<RunSummary>, ApiError> {
        Ok(self
            .runs
            .list_runs_by_workflow_sha(auth, sha, limit)
            .await?)
    }

    /// Distinct inline definitions among the tenant's runs, newest first,
    /// up to `limit` rows: the same rows the workflows page renders, so
    /// the live stream's count cannot drift from the page.
    pub async fn list_inline_snapshots(
        &self,
        auth: &AuthContext,
        limit: u32,
    ) -> Result<Vec<InlineWorkflowSnapshot>, ApiError> {
        Ok(self.runs.list_inline_snapshots(auth, limit).await?)
    }

    pub async fn tasks(
        &self,
        auth: &AuthContext,
        id: RunId,
    ) -> Result<Vec<WorkflowTask>, ApiError> {
        Ok(self.runs.list_tasks(auth, id).await?)
    }

    /// Attempts of a run's tasks, oldest first per task.
    pub async fn attempts(
        &self,
        auth: &AuthContext,
        id: RunId,
    ) -> Result<Vec<TaskAttempt>, ApiError> {
        // 404 for a run the tenant cannot see, then the same-tenant join
        // restricts the attempt rows (defense in depth).
        self.get(auth, id).await?;
        Ok(self.runs.list_attempts(auth, id).await?)
    }

    pub async fn latest_approval(
        &self,
        auth: &AuthContext,
        id: RunId,
    ) -> Result<Option<ApprovalRequest>, ApiError> {
        Ok(self.runs.get_latest_approval(auth, id).await?)
    }

    /// The newest events of a run, oldest first.
    pub async fn recent_events(
        &self,
        auth: &AuthContext,
        id: RunId,
    ) -> Result<Vec<RunEvent>, ApiError> {
        Ok(self
            .runs
            .list_recent_events(auth, id, MAX_RECENT_EVENTS_QUERY)
            .await?)
    }

    /// Live output of the run's steps with `seq > after_seq`.
    ///
    /// `404` for a run the tenant cannot see.
    pub async fn output_after(
        &self,
        auth: &AuthContext,
        run_id: RunId,
        after_seq: i64,
        limit: u32,
    ) -> Result<Vec<LiveOutputChunk>, ApiError> {
        self.get(auth, run_id).await?;
        Ok(self
            .runs
            .list_task_output(auth, run_id, after_seq, limit)
            .await?)
    }

    /// Up to `limit` events with `seq > after_seq`, oldest first. For
    /// streams, which have already established that the run is visible.
    pub async fn events_after(
        &self,
        auth: &AuthContext,
        id: RunId,
        after_seq: i64,
        limit: u32,
    ) -> Result<Vec<RunEvent>, ApiError> {
        Ok(self.runs.list_events(auth, id, after_seq, limit).await?)
    }

    /// One page of events; `404` for an unknown run rather than an empty page.
    pub async fn event_page(
        &self,
        auth: &AuthContext,
        id: RunId,
        after_seq: i64,
        limit: u32,
    ) -> Result<EventPage, ApiError> {
        let after_seq = validate_event_cursor(after_seq)?;
        self.get(auth, id).await?;
        // limit + 1 (the port allows 501) keeps `has_more` exact at limit 500.
        let mut events = self
            .events_after(auth, id, after_seq, limit.saturating_add(1))
            .await?;
        let limit = usize::try_from(limit).unwrap_or(usize::MAX);
        let has_more = events.len() > limit;
        events.truncate(limit);
        Ok(EventPage {
            next_after_seq: events.last().map_or(after_seq, |e| e.seq),
            events,
            has_more,
        })
    }
}
