//! Change notifications, next-due lookups and live output against PostgreSQL.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::time::Duration;

use chrono::Utc;
use factory_core::error::RunStoreError;
use factory_core::events::{ChangeEvent, ChangeSubscription, EventBus, ResourceKind};
use factory_core::ids::{CommitSha, ExternalExecutionId, IdempotencyKey, LeaseEpoch, WorkerId};
use factory_core::model::{
    AttemptKind, CreateRunRequest, OutputChunk, ProcessStream, RunLimits, RunTarget,
    RunWorkflowSource,
};
use factory_core::ports::{RunControlStore, RunQueryStore, RunWorkerStore};
use factory_store_pg::{PgEventBus, PgStore};
use sqlx::PgPool;
use tokio_util::sync::CancellationToken;

mod common;

fn request() -> CreateRunRequest {
    CreateRunRequest {
        workflow: RunWorkflowSource::Inline {
            workflow_name: "walking-skeleton".to_owned(),
            workflow_yaml: include_str!("../../../examples/walking-skeleton.yaml").to_owned(),
        },
        target: RunTarget::Url("/tmp/repo".to_owned()),
        base_commit_sha: CommitSha::parse("abc1234000000000000000000000000000000000").unwrap(),
        prompt: "Build feature".to_owned(),
        verify_command: vec!["true".to_owned()],
        limits: RunLimits::builder().build().unwrap(),
        llm_provider_ids: vec![],
        mcp_server_ids: vec![],
    }
}

async fn expect_event(changes: &mut ChangeSubscription, wanted: &ChangeEvent) {
    tokio::time::timeout(Duration::from_secs(5), async {
        while changes.recv().await.as_ref() != Some(wanted) {}
    })
    .await
    .unwrap_or_else(|_| panic!("no {wanted:?} notification"));
}

#[sqlx::test(migrations = "./migrations")]
async fn output_is_fenced_bounded_announced_and_pruned(pool: PgPool) {
    let cancel = CancellationToken::new();
    let bus = PgEventBus::connect(pool.clone(), cancel.clone())
        .await
        .unwrap();
    let mut changes = bus.subscribe();
    let store = PgStore::new(pool);
    let auth = common::test_auth(&store).await;
    let now = Utc::now();
    let run_id = store
        .create_run_idempotent(
            &auth,
            &IdempotencyKey::parse("live-output").unwrap(),
            &request(),
            now,
        )
        .await
        .unwrap()
        .into_inner()
        .id;
    expect_event(&mut changes, &ChangeEvent::TaskReady).await;

    let worker = WorkerId::parse("w1").unwrap();
    let claimed = store
        .claim_next_task(&worker, Duration::from_secs(60), now)
        .await
        .unwrap()
        .unwrap();
    // The lease is the next thing maintenance has to act on.
    let due = store.next_maintenance_due(Utc::now()).await.unwrap();
    assert!(
        due.is_some_and(|due| due <= Duration::from_secs(60)),
        "{due:?}"
    );

    let attempt = store
        .record_attempt_started(
            &factory_core::ports::LeaseFence {
                run_id: claimed.run.id,
                task_id: claimed.task.id,
                lease_owner: worker.clone(),
                lease_epoch: claimed.lease_epoch,
            },
            &ExternalExecutionId::fresh(),
            AttemptKind::Agent,
            now,
        )
        .await
        .unwrap();
    let chunk = |content: &str| OutputChunk {
        stream: ProcessStream::Stdout,
        content: content.to_owned(),
    };
    for content in ["aaaaaaaaaa", "bbbbbbbbbb", "cccccccccc"] {
        store
            .append_attempt_output(
                attempt.id,
                &factory_core::ports::LeaseFence {
                    run_id: claimed.run.id,
                    task_id: claimed.task.id,
                    lease_owner: worker.clone(),
                    lease_epoch: claimed.lease_epoch,
                },
                &[chunk(content)],
                20,
            )
            .await
            .unwrap();
    }
    expect_event(
        &mut changes,
        &ChangeEvent::TaskOutput {
            tenant_id: auth.tenant_id,
            run_id,
        },
    )
    .await;

    let kept = store.list_task_output(&auth, run_id, 0, 100).await.unwrap();
    let kept: Vec<_> = kept.iter().map(|c| (c.seq, c.content.as_str())).collect();
    assert_eq!(kept, [(2, "bbbbbbbbbb"), (3, "cccccccccc")]);

    let stale = store
        .append_attempt_output(
            attempt.id,
            &factory_core::ports::LeaseFence {
                run_id: claimed.run.id,
                task_id: claimed.task.id,
                lease_owner: worker.clone(),
                lease_epoch: LeaseEpoch::ZERO,
            },
            &[chunk("late")],
            20,
        )
        .await;
    assert!(
        matches!(stale, Err(RunStoreError::StaleLease { .. })),
        "{stale:?}"
    );
    let other = WorkerId::parse("w2").unwrap();
    let stale = store
        .append_attempt_output(
            attempt.id,
            &factory_core::ports::LeaseFence {
                run_id: claimed.run.id,
                task_id: claimed.task.id,
                lease_owner: other.clone(),
                lease_epoch: claimed.lease_epoch,
            },
            &[chunk("late")],
            20,
        )
        .await;
    assert!(
        matches!(stale, Err(RunStoreError::StaleLease { .. })),
        "{stale:?}"
    );

    // A running attempt keeps its output however old it is.
    let later = now + chrono::Duration::hours(1);
    sqlx::query("UPDATE workflow_tasks SET lease_expires_at = NOW() + INTERVAL '1 day'")
        .execute(store.pool())
        .await
        .unwrap();
    store.sweep_maintenance(later, 50).await.unwrap();
    let running = store.list_task_output(&auth, run_id, 0, 100).await.unwrap();
    assert_eq!(running.len(), 2);

    // Retention counts from the end of the step, however old its output is.
    sqlx::query("UPDATE task_attempts SET status = 'completed', finished_at = $1")
        .bind(later)
        .execute(store.pool())
        .await
        .unwrap();
    store.sweep_maintenance(later, 50).await.unwrap();
    let recent = store.list_task_output(&auth, run_id, 0, 100).await.unwrap();
    assert_eq!(recent.len(), 2);

    // More than one batch goes in a single sweep.
    sqlx::query(
        "INSERT INTO task_output_chunks \
             (run_id, seq, task_id, attempt_id, stream, content, end_offset, created_at) \
         SELECT run_id, seq + n, task_id, attempt_id, stream, content, end_offset, created_at \
         FROM task_output_chunks, generate_series(10, 1200) AS n WHERE seq = 3",
    )
    .execute(store.pool())
    .await
    .unwrap();
    let later = later + chrono::Duration::hours(1);
    store.sweep_maintenance(later, 50).await.unwrap();
    let finished = store.list_task_output(&auth, run_id, 0, 100).await.unwrap();
    assert_eq!(finished, []);
    cancel.cancel();
}

#[sqlx::test(migrations = "./migrations")]
async fn writes_to_listed_resources_are_announced(pool: PgPool) {
    let cancel = CancellationToken::new();
    let bus = PgEventBus::connect(pool.clone(), cancel.clone())
        .await
        .unwrap();
    let mut changes = bus.subscribe();
    let store = PgStore::new(pool);
    let auth = common::test_auth(&store).await;

    // Written directly: no application code could announce it.
    sqlx::query(
        "INSERT INTO forge_connections \
             (id, tenant_id, host, installation_id, account_id, account_login, account_type, \
              created_by_user_id, created_at) \
         VALUES ($1, $2, 'github.com', 1, 1, 'org', 'organization', $3, NOW())",
    )
    .bind(uuid::Uuid::new_v4())
    .bind(auth.tenant_id)
    .bind(auth.user_id)
    .execute(store.pool())
    .await
    .unwrap();

    expect_event(
        &mut changes,
        &ChangeEvent::Resource {
            tenant_id: auth.tenant_id,
            resource: ResourceKind::ForgeConnection,
        },
    )
    .await;
    cancel.cancel();
}
