//! Consumer-owned persistence ports for work items, intake rules, and the
//! coalesced status-reporting outbox (issue #146).

use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use uuid::Uuid;

use crate::error::IntakeStoreError;
use crate::identity::AuthContext;
use crate::ids::{CommitSha, IntakeRuleId, RepositoryId, WorkItemId};

use super::rules::{IntakeRule, IntakeRuleListCursor, IntakeRulePatch, NewIntakeRule, TriggerKind};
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
    ) -> Result<EnqueueOutcome, IntakeStoreError>;

    async fn get_work_item(
        &self,
        auth: &AuthContext,
        id: WorkItemId,
    ) -> Result<WorkItem, IntakeStoreError>;

    async fn list_work_items(
        &self,
        auth: &AuthContext,
        filter: &WorkItemFilter,
    ) -> Result<Vec<WorkItem>, IntakeStoreError>;

    async fn update_work_item(
        &self,
        auth: &AuthContext,
        id: WorkItemId,
        patch: &WorkItemPatch,
        now: DateTime<Utc>,
    ) -> Result<WorkItem, IntakeStoreError>;

    async fn cancel_work_item(
        &self,
        auth: &AuthContext,
        id: WorkItemId,
        now: DateTime<Utc>,
    ) -> Result<WorkItem, IntakeStoreError>;

    async fn retry_work_item(
        &self,
        auth: &AuthContext,
        id: WorkItemId,
        now: DateTime<Utc>,
    ) -> Result<WorkItem, IntakeStoreError>;

    /// Lock-free scan selecting up to `limit` queued items ranked per repository
    /// so one capped repository cannot starve the candidate pool.
    async fn list_dispatch_candidates(
        &self,
        now: DateTime<Utc>,
        limit: u32,
    ) -> Result<Vec<DispatchCandidate>, IntakeStoreError>;

    /// Atomically locks the repository (`FOR NO KEY UPDATE`), locks the work
    /// item (`FOR UPDATE SKIP LOCKED`), rechecks capacity & authorization, and
    /// creates the workflow run.
    async fn dispatch_work_item(
        &self,
        candidate: &DispatchCandidate,
        base_commit_sha: &CommitSha,
        now: DateTime<Utc>,
    ) -> Result<DispatchOutcome, IntakeStoreError>;

    /// How long until the next deferred queued item becomes dispatchable.
    /// Items already due are excluded: they wait for capacity, which is
    /// announced as a change.
    async fn next_dispatch_due(
        &self,
        now: DateTime<Utc>,
    ) -> Result<Option<Duration>, IntakeStoreError>;

    /// Records a transient dispatch failure and advances `next_dispatch_at`.
    async fn defer_dispatch_retry(
        &self,
        tenant_id: Uuid,
        id: WorkItemId,
        next_dispatch_at: DateTime<Utc>,
        reason: &str,
        now: DateTime<Utc>,
    ) -> Result<(), IntakeStoreError>;

    /// Marks a queued work item permanently failed after an unrecoverable
    /// dispatch or configuration error.
    async fn fail_dispatch_permanent(
        &self,
        tenant_id: Uuid,
        id: WorkItemId,
        reason: &str,
        now: DateTime<Utc>,
    ) -> Result<(), IntakeStoreError>;
}

/// Tenant-scoped intake rule administration and matching port.
#[async_trait]
pub trait IntakeRuleStore: Send + Sync + 'static {
    async fn create_intake_rule(
        &self,
        auth: &AuthContext,
        rule: &NewIntakeRule,
        now: DateTime<Utc>,
    ) -> Result<IntakeRule, IntakeStoreError>;

    /// Lists active intake rules ordered by `created_at DESC, id DESC`.
    /// `after` is the keyset cursor of the last row of the previous page
    /// (`None` for the first page).
    async fn list_intake_rules(
        &self,
        auth: &AuthContext,
        repository_id: Option<RepositoryId>,
        limit: u32,
        after: Option<IntakeRuleListCursor>,
    ) -> Result<Vec<IntakeRule>, IntakeStoreError>;

    async fn get_intake_rule(
        &self,
        auth: &AuthContext,
        id: IntakeRuleId,
    ) -> Result<IntakeRule, IntakeStoreError>;

    async fn update_intake_rule(
        &self,
        auth: &AuthContext,
        id: IntakeRuleId,
        patch: &IntakeRulePatch,
        now: DateTime<Utc>,
    ) -> Result<IntakeRule, IntakeStoreError>;

    async fn archive_intake_rule(
        &self,
        auth: &AuthContext,
        id: IntakeRuleId,
        now: DateTime<Utc>,
    ) -> Result<(), IntakeStoreError>;

    /// System-scoped lookup of rules for one repository and trigger kind.
    /// With `include_inactive`, disabled and archived rules are returned too:
    /// the unlabel cancel path must still find the rule a queued item came
    /// from after it was disabled (#317 §1). Trigger paths pass `false`.
    async fn match_rules_for_repository(
        &self,
        tenant_id: Uuid,
        repository_id: RepositoryId,
        trigger_kind: TriggerKind,
        include_inactive: bool,
    ) -> Result<Vec<IntakeRule>, IntakeStoreError>;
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
    ) -> Result<Vec<ClaimedOutboxItem>, IntakeStoreError>;

    /// How long until a pending entry can next be claimed, on the database
    /// clock: its retry time, or the expiry of another replica's claim.
    async fn next_outbox_due(&self) -> Result<Option<Duration>, IntakeStoreError>;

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
    ) -> Result<(), IntakeStoreError>;

    /// Reschedules a failed delivery with backoff when `claim_token` still matches.
    async fn reschedule_retry(
        &self,
        work_item_id: WorkItemId,
        claim_token: Uuid,
        claimed_generation: i64,
        next_attempt_at: DateTime<Utc>,
        error: &str,
        now: DateTime<Utc>,
    ) -> Result<(), IntakeStoreError>;

    /// Moves an exhausted delivery to `dead_letter` (unless a newer generation arrived).
    async fn mark_dead_letter(
        &self,
        work_item_id: WorkItemId,
        claim_token: Uuid,
        claimed_generation: i64,
        error: &str,
        now: DateTime<Utc>,
    ) -> Result<(), IntakeStoreError>;
}
