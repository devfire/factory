//! Consumer-owned persistence ports for work items, intake rules, and the
//! coalesced status-reporting outbox (issue #146).

use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use uuid::Uuid;

use crate::error::StoreError;
use crate::identity::AuthContext;
use crate::ids::{CommitSha, IntakeRuleId, RepositoryId, WorkItemId};

use super::rules::{IntakeRule, IntakeRulePatch, NewIntakeRule, TriggerKind};
use super::types::{
    ClaimedOutboxItem, DispatchCandidate, DispatchOutcome, EnqueueOutcome, NewWorkItem, WorkItem,
    WorkItemFilter, WorkItemPatch,
};

/// Tenant-scoped work item backlog and dispatcher persistence port.
#[async_trait]
pub trait WorkItemStore: Send + Sync + 'static {
    /// Enqueues a work item, returning [`EnqueueOutcome::Deduplicated`] when an
    /// active item already holds the same `(tenant, repository, external_dedup_key)`.
    async fn enqueue_work_item(
        &self,
        item: &NewWorkItem,
        now: DateTime<Utc>,
    ) -> Result<EnqueueOutcome, StoreError>;

    async fn get_work_item(
        &self,
        auth: &AuthContext,
        id: WorkItemId,
    ) -> Result<WorkItem, StoreError>;

    /// System-scoped read used by the status reporter after claiming an outbox row.
    async fn get_work_item_system(
        &self,
        tenant_id: Uuid,
        id: WorkItemId,
    ) -> Result<Option<WorkItem>, StoreError>;

    async fn list_work_items(
        &self,
        auth: &AuthContext,
        filter: &WorkItemFilter,
    ) -> Result<Vec<WorkItem>, StoreError>;

    async fn update_work_item(
        &self,
        auth: &AuthContext,
        id: WorkItemId,
        patch: &WorkItemPatch,
        now: DateTime<Utc>,
    ) -> Result<WorkItem, StoreError>;

    async fn cancel_work_item(
        &self,
        auth: &AuthContext,
        id: WorkItemId,
        now: DateTime<Utc>,
    ) -> Result<WorkItem, StoreError>;

    async fn retry_work_item(
        &self,
        auth: &AuthContext,
        id: WorkItemId,
        now: DateTime<Utc>,
    ) -> Result<WorkItem, StoreError>;

    /// Lock-free scan selecting up to `limit` queued items ranked per repository
    /// so one capped repository cannot starve the candidate pool.
    async fn list_dispatch_candidates(
        &self,
        now: DateTime<Utc>,
        limit: u32,
    ) -> Result<Vec<DispatchCandidate>, StoreError>;

    /// Atomically locks the repository (`FOR NO KEY UPDATE`), locks the work
    /// item (`FOR UPDATE SKIP LOCKED`), rechecks capacity & authorization, and
    /// creates the workflow run.
    async fn dispatch_work_item(
        &self,
        candidate: &DispatchCandidate,
        base_commit_sha: &CommitSha,
        now: DateTime<Utc>,
    ) -> Result<DispatchOutcome, StoreError>;

    /// Records a transient dispatch failure and advances `next_dispatch_at`.
    async fn defer_dispatch_retry(
        &self,
        tenant_id: Uuid,
        id: WorkItemId,
        next_dispatch_at: DateTime<Utc>,
        reason: &str,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError>;

    /// Marks a queued work item permanently failed after an unrecoverable
    /// dispatch or configuration error.
    async fn fail_dispatch_permanent(
        &self,
        tenant_id: Uuid,
        id: WorkItemId,
        reason: &str,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError>;

    /// Cancels any `pending_triage`, `triaging`, or `queued` item matching an
    /// external deduplication key (e.g., on GitHub unlabel or issue close).
    async fn cancel_active_by_dedup_key(
        &self,
        tenant_id: Uuid,
        repository_id: RepositoryId,
        external_dedup_key: &str,
        reason: &str,
        now: DateTime<Utc>,
    ) -> Result<u64, StoreError>;
}

/// Tenant-scoped intake rule administration and matching port.
#[async_trait]
pub trait IntakeRuleStore: Send + Sync + 'static {
    async fn create_intake_rule(
        &self,
        auth: &AuthContext,
        rule: &NewIntakeRule,
        now: DateTime<Utc>,
    ) -> Result<IntakeRule, StoreError>;

    async fn list_intake_rules(
        &self,
        auth: &AuthContext,
        repository_id: Option<RepositoryId>,
        limit: u32,
    ) -> Result<Vec<IntakeRule>, StoreError>;

    async fn get_intake_rule(
        &self,
        auth: &AuthContext,
        id: IntakeRuleId,
    ) -> Result<IntakeRule, StoreError>;

    async fn update_intake_rule(
        &self,
        auth: &AuthContext,
        id: IntakeRuleId,
        patch: &IntakeRulePatch,
        now: DateTime<Utc>,
    ) -> Result<IntakeRule, StoreError>;

    async fn archive_intake_rule(
        &self,
        auth: &AuthContext,
        id: IntakeRuleId,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError>;

    /// System-scoped lookup of enabled rules for one repository and trigger kind.
    async fn match_rules_for_repository(
        &self,
        tenant_id: Uuid,
        repository_id: RepositoryId,
        trigger_kind: TriggerKind,
    ) -> Result<Vec<IntakeRule>, StoreError>;
}

/// Generation-fenced, lease-isolated coalesced status outbox port.
#[async_trait]
pub trait StatusOutboxStore: Send + Sync + 'static {
    /// Claims due outbox entries using the database clock (`NOW()`) and a fresh
    /// `claim_token` per row so no second replica can double-claim a live lease.
    async fn claim_due_outbox(
        &self,
        lease_ttl: Duration,
        limit: u32,
    ) -> Result<Vec<ClaimedOutboxItem>, StoreError>;

    /// Marks the claimed generation delivered (and persists `status_comment_id`
    /// if returned, but only while `claim_token` still matches: a reporter
    /// that lost its lease must not overwrite the current holder's id).
    /// If a newer generation arrived in flight, keeps the row
    /// `pending` and clears the lease for immediate re-delivery.
    async fn mark_delivered(
        &self,
        work_item_id: WorkItemId,
        claim_token: Uuid,
        claimed_generation: i64,
        status_comment_id: Option<i64>,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError>;

    /// Reschedules a failed delivery with backoff when `claim_token` still matches.
    async fn reschedule_retry(
        &self,
        work_item_id: WorkItemId,
        claim_token: Uuid,
        claimed_generation: i64,
        next_attempt_at: DateTime<Utc>,
        error: &str,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError>;

    /// Moves an exhausted delivery to `dead_letter` (unless a newer generation arrived).
    async fn mark_dead_letter(
        &self,
        work_item_id: WorkItemId,
        claim_token: Uuid,
        claimed_generation: i64,
        error: &str,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError>;
}
