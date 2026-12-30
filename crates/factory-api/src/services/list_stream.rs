//! Live snapshots of tenant state, transport-free: `/v1` and the Web UI frame
//! the same items as SSE.
//!
//! A stream reads once, then again only when a change notification matches.
//! It delivers a snapshot when the result differs from the last one, so a
//! consumer that reconnects or falls behind needs no cursor: the next
//! snapshot is the current state.

use std::future::Future;
use std::time::Duration;

use axum::http::StatusCode;
use factory_core::events::ChangeEvent;
use factory_core::identity::AuthContext;
use factory_core::ids::{WorkItemId, WorkflowId};
use factory_core::intake::{WorkItem, WorkItemFilter};
use factory_core::model::WorkflowRun;
use tokio_stream::wrappers::ReceiverStream;

use crate::ApiState;
use crate::error::ApiError;
use crate::services::stream::{
    ActiveSseGuard, SSE_MIN_READ_GAP, SessionRef, StreamLoop, StreamScope, WaitOutcome,
};

/// One item of a live snapshot stream.
#[derive(Debug)]
pub enum SnapshotItem<T> {
    Snapshot(T),
    /// A read failed; the stream stays open and retries after this delay.
    Retry(Duration),
}

impl<T> SnapshotItem<T> {
    /// The same item with its snapshot converted by `f`.
    pub fn map<U>(self, f: impl FnOnce(T) -> U) -> SnapshotItem<U> {
        match self {
            Self::Snapshot(snapshot) => SnapshotItem::Snapshot(f(snapshot)),
            Self::Retry(delay) => SnapshotItem::Retry(delay),
        }
    }
}

/// The items of one snapshot stream.
pub type SnapshotStream<T> = ReceiverStream<SnapshotItem<T>>;

impl ApiState {
    /// Follows the backlog entries matching `filter`, in dispatch order.
    ///
    /// `503` when a stream cap is reached.
    pub async fn follow_work_items(
        &self,
        auth: AuthContext,
        session: SessionRef,
        filter: WorkItemFilter,
    ) -> Result<SnapshotStream<Vec<WorkItem>>, ApiError> {
        let service = self.work_items();
        let tenant = auth.tenant_id;
        self.follow_snapshots(
            auth.clone(),
            session,
            move |event| matches_work_item(event, tenant, None),
            move || {
                let (service, auth, filter) = (service.clone(), auth.clone(), filter.clone());
                async move { service.list(&auth, &filter).await }
            },
        )
        .await
    }

    /// Follows one work item.
    ///
    /// `404` for an item the tenant cannot see, `503` when a stream cap is
    /// reached.
    pub async fn follow_work_item(
        &self,
        auth: AuthContext,
        session: SessionRef,
        id: WorkItemId,
    ) -> Result<SnapshotStream<WorkItem>, ApiError> {
        let service = self.work_items();
        let tenant = auth.tenant_id;
        self.follow_snapshots(
            auth.clone(),
            session,
            move |event| matches_work_item(event, tenant, Some(id)),
            move || {
                let (service, auth) = (service.clone(), auth.clone());
                async move { service.get(&auth, id).await }
            },
        )
        .await
    }

    /// Follows the newest `limit` runs, optionally of one saved workflow.
    ///
    /// `404` for an unknown workflow, `503` when a stream cap is reached.
    pub async fn follow_runs(
        &self,
        auth: AuthContext,
        session: SessionRef,
        workflow_id: Option<WorkflowId>,
        limit: u32,
    ) -> Result<SnapshotStream<Vec<WorkflowRun>>, ApiError> {
        let service = self.runs();
        let tenant = auth.tenant_id;
        self.follow_snapshots(
            auth.clone(),
            session,
            move |event| match event {
                ChangeEvent::Run { tenant_id, .. } => *tenant_id == tenant,
                ChangeEvent::Resync => true,
                ChangeEvent::Workflow { .. }
                | ChangeEvent::WorkItem { .. }
                | ChangeEvent::Resource { .. }
                | ChangeEvent::TaskReady
                | ChangeEvent::CapacityFreed
                | ChangeEvent::TaskOutput { .. }
                | ChangeEvent::TraceSpans { .. }
                | ChangeEvent::TraceExport => false,
            },
            move || {
                let (service, auth) = (service.clone(), auth.clone());
                async move {
                    match workflow_id {
                        Some(id) => service.list_for_workflow(&auth, id, limit, None).await,
                        None => service.list(&auth, limit, None).await,
                    }
                }
            },
        )
        .await
    }

    pub(crate) async fn follow_snapshots<T, M, R, F>(
        &self,
        auth: AuthContext,
        session: SessionRef,
        matches: M,
        read: R,
    ) -> Result<SnapshotStream<T>, ApiError>
    where
        T: Clone + PartialEq + Send + Sync + 'static,
        M: Fn(&ChangeEvent) -> bool + Send + Sync + 'static,
        R: Fn() -> F + Send + 'static,
        F: Future<Output = Result<T, ApiError>> + Send,
    {
        let permit = self.streams.quota.try_acquire(&auth, &session)?;
        // Subscribes before the first read, so no change can fall between them.
        let (stream, items) = self.stream_loop(StreamScope {
            auth,
            session,
            run_id: None,
            min_read_gap: SSE_MIN_READ_GAP,
        });
        // Read here so a refusal is the response, not a silent stream.
        let first = read().await?;
        tokio::spawn(async move {
            let _permit = permit;
            let _guard = ActiveSseGuard::enter();
            drive_snapshots(stream, first, matches, read).await;
        });
        Ok(items)
    }
}

fn matches_work_item(event: &ChangeEvent, tenant: uuid::Uuid, id: Option<WorkItemId>) -> bool {
    match event {
        ChangeEvent::WorkItem {
            tenant_id,
            work_item_id,
        } => *tenant_id == tenant && id.is_none_or(|id| id == *work_item_id),
        ChangeEvent::Resync => true,
        ChangeEvent::Run { .. }
        | ChangeEvent::Workflow { .. }
        | ChangeEvent::Resource { .. }
        | ChangeEvent::TaskReady
        | ChangeEvent::CapacityFreed
        | ChangeEvent::TaskOutput { .. }
        | ChangeEvent::TraceSpans { .. }
        | ChangeEvent::TraceExport => false,
    }
}

async fn drive_snapshots<T, M, R, F>(
    mut stream: StreamLoop<SnapshotItem<T>>,
    first: T,
    matches: M,
    read: R,
) where
    T: Clone + PartialEq + Send + Sync + 'static,
    M: Fn(&ChangeEvent) -> bool + Send + Sync,
    R: Fn() -> F + Send,
    F: Future<Output = Result<T, ApiError>> + Send,
{
    let mut sent = first.clone();
    if !stream.send(SnapshotItem::Snapshot(first)).await {
        return;
    }
    let mut changed = false;
    loop {
        if !changed {
            match stream.wait_for_change(&matches).await {
                WaitOutcome::Changed => changed = true,
                WaitOutcome::Stopped => return,
            }
        }
        if !stream.revalidate_if_due().await {
            return;
        }
        match read().await {
            Ok(current) => {
                stream.reset_backoff();
                changed = false;
                if current != sent {
                    sent = current.clone();
                    if !stream.send(SnapshotItem::Snapshot(current)).await {
                        return;
                    }
                }
            }
            // What was followed no longer exists.
            Err(err) if err.status == StatusCode::NOT_FOUND => return,
            Err(err) => {
                tracing::warn!(
                    tenant_id = %stream.auth().tenant_id,
                    error = %err.detail,
                    "snapshot stream read failed"
                );
                // `changed` stays set: the retry reads without waiting.
                if !stream.backoff_and_sleep(SnapshotItem::Retry).await {
                    return;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn work_item_events_match_by_tenant_and_id() {
        let tenant = uuid::Uuid::from_u128(1);
        let id = WorkItemId::from_uuid(uuid::Uuid::from_u128(2));
        let event = ChangeEvent::WorkItem {
            tenant_id: tenant,
            work_item_id: id,
        };
        assert!(matches_work_item(&event, tenant, None));
        assert!(matches_work_item(&event, tenant, Some(id)));
        assert!(!matches_work_item(&event, uuid::Uuid::from_u128(9), None));
        let other = WorkItemId::from_uuid(uuid::Uuid::from_u128(3));
        assert!(!matches_work_item(&event, tenant, Some(other)));
        assert!(matches_work_item(&ChangeEvent::Resync, tenant, Some(other)));
    }
}
