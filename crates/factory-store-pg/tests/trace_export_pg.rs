//! OTLP trace export (#267): finished attempts and runs are queued by the
//! database, sent per destination, retried, dead-lettered and resent when data
//! arrives later.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use secrecy::{ExposeSecret as _, SecretString};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, TimeZone, Utc};
use factory_core::error::HarnessError;
use factory_core::error::RunStoreError;
use factory_core::events::{BroadcastEventBus, ChangeEvent};
use factory_core::identity::AuthContext;
use factory_core::ids::{
    IdempotencyKey, RunId, Sha256Hex, TraceDestinationId, WorkerId, WorkflowId,
};
use factory_core::llm_crypto::{SecretDecryptionRing, SecretEncryption, generate_keypair};
use factory_core::model::{
    CostUsd, CreateWorkflowRequest, CreateWorkflowRevisionRequest, HarnessRequest, OutputSink,
    RetryPolicy, TaskOutcome,
};
use factory_core::ports::{HarnessRunner, RunControlStore, WorkflowStore};
use factory_core::trace::{
    AuthHeaders, ExportBatch, ExportError, ExportTarget, NewTraceDestination, OtlpEndpoint,
    StoredAuth, TraceDestinationError, TraceDestinationPatch, TraceDestinationStore,
    TraceExportLoop, TraceExportStore, TraceExporter, TraceSink,
};
use factory_core::worker::{Worker, WorkerConfig};
use factory_store_pg::PgStore;
use sqlx::PgPool;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

mod common;
#[allow(dead_code)]
mod worker_support;

use common::test_auth;
use worker_support::{MovableClock, base_req};

const LEASE: Duration = Duration::from_secs(60);

fn now() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 15, 12, 0, 0).unwrap()
}

struct PlanningHarness;

#[async_trait]
impl HarnessRunner for PlanningHarness {
    async fn execute(
        &self,
        req: HarnessRequest,
        _deadline: Instant,
        _cancel: CancellationToken,
        _output: OutputSink,
        _trace: TraceSink,
    ) -> Result<TaskOutcome, HarnessError> {
        Ok(TaskOutcome {
            exit_code: 0,
            stdout: "{\"type\":\"agent_start\"}\n".to_owned(),
            stderr: String::new(),
            cost_usd: Some(CostUsd::try_from_micros(100_000).unwrap()),
            structured_output: None,
            collected_artifacts: req
                .expected_output_artifacts
                .into_iter()
                .map(|path| (path, b"# Plan".to_vec()))
                .collect(),
            published_revision: None,
            change_request_url: None,
            llm_provider_costs: Vec::new(),
            llm_provider_id: None,
        })
    }
}

/// Answers each destination by the host of its endpoint.
#[derive(Default)]
struct FakeReceiver {
    received: Mutex<Vec<(TraceDestinationId, ExportBatch)>>,
    calls: Mutex<Vec<TraceDestinationId>>,
}

impl FakeReceiver {
    fn calls_to(&self, id: TraceDestinationId) -> usize {
        self.calls
            .lock()
            .unwrap()
            .iter()
            .filter(|destination| **destination == id)
            .count()
    }

    fn received_by(&self, id: TraceDestinationId) -> Vec<ExportBatch> {
        self.received
            .lock()
            .unwrap()
            .iter()
            .filter(|(destination, _)| *destination == id)
            .map(|(_, batch)| batch.clone())
            .collect()
    }
}

#[async_trait]
impl TraceExporter for FakeReceiver {
    async fn export(&self, target: &ExportTarget, batch: &ExportBatch) -> Result<(), ExportError> {
        self.calls.lock().unwrap().push(target.id);
        if target.endpoint.contains("failing") {
            return Err(ExportError::Status(500));
        }
        if target.endpoint.contains("rejected") {
            return Err(ExportError::Rejected);
        }
        if target.endpoint.contains("hanging") {
            std::future::pending::<()>().await;
        }
        self.received
            .lock()
            .unwrap()
            .push((target.id, batch.clone()));
        Ok(())
    }
}

async fn destination(store: &PgStore, auth: &AuthContext, host: &str) -> TraceDestinationId {
    store
        .create_trace_destination(
            auth,
            NewTraceDestination {
                id: TraceDestinationId::new(),
                name: host.to_owned(),
                endpoint: OtlpEndpoint::parse(&format!("https://{host}.example.com")).unwrap(),
                auth: StoredAuth::SignedToken {
                    issuer: "https://factory.example.com".to_owned(),
                },
                capture_content: false,
                enabled: true,
            },
            now(),
        )
        .await
        .unwrap()
        .id
}

const SKELETON: &str = include_str!("../../../examples/walking-skeleton.yaml");

/// The skeleton workflow, naming `destinations` (JSON is a YAML list).
fn skeleton(destinations: &[&str]) -> String {
    let names = serde_json::to_string(destinations).unwrap();
    format!("{SKELETON}\ntrace_destinations: {names}\n")
}

/// Runs the first step of a run naming every destination of the tenant.
async fn run_one_step(store: &Arc<PgStore>, auth: &AuthContext) -> RunId {
    let held = store.list_trace_destinations(auth).await.unwrap();
    let names: Vec<&str> = held.iter().map(|d| d.name.as_str()).collect();
    run_naming(store, auth, &names).await
}

/// Runs the first step of a run, which then waits for approval.
async fn run_naming(store: &Arc<PgStore>, auth: &AuthContext, names: &[&str]) -> RunId {
    let (clock, _) = MovableClock::at(now());
    let worker = Worker::new(
        WorkerConfig::default_for(WorkerId::parse("worker-1").unwrap()),
        store.clone(),
        store.clone(),
        Arc::new(PlanningHarness),
        clock,
        Arc::new(BroadcastEventBus::default()),
    );
    let run_id = store
        .create_run_idempotent(
            auth,
            &IdempotencyKey::parse("exported").unwrap(),
            &base_req("walking-skeleton", &skeleton(names)),
            now(),
        )
        .await
        .unwrap()
        .into_inner()
        .id;
    assert!(worker.step_once(CancellationToken::new()).await.unwrap());
    run_id
}

/// `(unit, status, attempts)` of a destination's rows.
async fn rows(store: &PgStore, id: TraceDestinationId) -> Vec<(String, String, i32)> {
    sqlx::query_as(
        "SELECT unit, status, attempts FROM trace_exports WHERE destination_id = $1 ORDER BY unit",
    )
    .bind(id.as_uuid())
    .fetch_all(store.pool())
    .await
    .unwrap()
}

/// Runs one export loop until every row of each destination has its status.
/// One loop, since a row a stopped loop was sending stays leased.
async fn export_until(
    store: &Arc<PgStore>,
    receiver: &Arc<FakeReceiver>,
    wanted: &[(TraceDestinationId, &str)],
) {
    let events = Arc::new(BroadcastEventBus::default());
    let export = TraceExportLoop::new(store.clone(), receiver.clone(), events.clone())
        .with_retry_policy(RetryPolicy {
            max_attempts: 3,
            initial_interval: Duration::from_millis(10),
            max_interval: Duration::from_millis(10),
            backoff_multiplier: 1.0,
        });
    let cancel = CancellationToken::new();
    let token = cancel.clone();
    let task = tokio::spawn(async move { export.run_until_cancelled(token).await });
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            let mut reached = true;
            for &(id, status) in wanted {
                let held = rows(store, id).await;
                reached &= !held.is_empty() && held.iter().all(|row| row.1 == status);
            }
            if reached {
                break;
            }
            events.publish(ChangeEvent::TraceExport);
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("rows did not reach the status");
    cancel.cancel();
    // A hanging send holds the drain to its deadline.
    task.abort();
}

#[sqlx::test(migrations = "./migrations")]
async fn attempts_and_runs_are_sent_and_new_data_is_sent_again(pool: PgPool) {
    let store = Arc::new(PgStore::new(pool));
    let auth = test_auth(&store).await;
    let id = destination(&store, &auth, "working").await;
    let run_id = run_one_step(&store, &auth).await;
    let receiver = Arc::new(FakeReceiver::default());

    // The worker released the attempt: nothing waits for the fallback delay.
    export_until(&store, &receiver, &[(id, "delivered")]).await;
    let first = receiver.received_by(id);
    assert_eq!(first.len(), 1);
    assert_eq!(first[0].trace_id, *run_id.as_uuid().as_bytes());
    let destination = store.get_trace_destination(&auth, id).await.unwrap();
    assert!(destination.last_success_at.is_some());

    // Spend recorded later is a resend of the same attempt, with the same ids.
    sqlx::query("UPDATE task_attempts SET cost_usd = cost_usd + 1")
        .execute(store.pool())
        .await
        .unwrap();
    export_until(&store, &receiver, &[(id, "delivered")]).await;
    let sent = receiver.received_by(id);
    assert_eq!(sent.len(), 2);
    let ids = |batch: &ExportBatch| batch.spans.iter().map(|s| s.span_id).collect::<Vec<_>>();
    assert_eq!(ids(&sent[0]), ids(&sent[1]));

    // A finished run queues the run unit.
    store
        .cancel_run_idempotent(
            &auth,
            &IdempotencyKey::parse("cancel").unwrap(),
            run_id,
            now(),
        )
        .await
        .unwrap();
    export_until(&store, &receiver, &[(id, "delivered")]).await;
    let units: Vec<String> = rows(&store, id).await.into_iter().map(|r| r.0).collect();
    assert_eq!(units, ["attempt", "run"]);
}

#[sqlx::test(migrations = "./migrations")]
async fn a_claim_carries_the_sealed_headers_as_they_are_now(pool: PgPool) {
    let store = Arc::new(PgStore::new(pool));
    let auth = test_auth(&store).await;
    let id = destination(&store, &auth, "working").await;
    let (public, private) = generate_keypair();
    let sealer = SecretEncryption::from_base64("v1", &public).unwrap();
    let endpoint = store
        .get_trace_destination(&auth, id)
        .await
        .unwrap()
        .endpoint;
    let headers = BTreeMap::from([("x-api-key".to_owned(), SecretString::from("k-1"))]);
    let sealed = AuthHeaders::headers(&headers)
        .unwrap()
        .seal(&sealer, auth.tenant_id, id, &endpoint)
        .unwrap();
    let patch = TraceDestinationPatch {
        auth: Some(StoredAuth::Static(sealed)),
        ..TraceDestinationPatch::default()
    };
    store
        .update_trace_destination(&auth, id, patch, now())
        .await
        .unwrap();
    run_one_step(&store, &auth).await;

    let claims = store.claim_exports(LEASE, &[], 10).await.unwrap();
    let StoredAuth::Static(claimed) = &claims[0].target.auth else {
        panic!("{:?}", claims[0].target.auth);
    };
    let mut ring = SecretDecryptionRing::new();
    ring.insert_base64("v1", private.expose_secret()).unwrap();
    let target = &claims[0].target;
    let opened = claimed
        .open(&ring, target.tenant_id, target.id, &target.endpoint)
        .unwrap();
    assert_eq!(opened.iter().collect::<Vec<_>>(), [("x-api-key", "k-1")]);
}

#[sqlx::test(migrations = "./migrations")]
async fn data_arriving_during_a_send_keeps_the_row_queued(pool: PgPool) {
    let store = Arc::new(PgStore::new(pool));
    let auth = test_auth(&store).await;
    let id = destination(&store, &auth, "working").await;
    run_one_step(&store, &auth).await;

    let claims = store.claim_exports(LEASE, &[], 10).await.unwrap();
    assert_eq!(claims.len(), 1);
    assert!(!claims[0].sent_before);
    // Leased: nobody else gets it.
    assert!(
        store
            .claim_exports(LEASE, &[], 10)
            .await
            .unwrap()
            .is_empty()
    );
    store.mark_export_sending(&claims[0]).await.unwrap();
    sqlx::query("UPDATE task_attempts SET cost_usd = cost_usd + 1")
        .execute(store.pool())
        .await
        .unwrap();
    store.mark_export_delivered(&claims[0], None).await.unwrap();

    assert_eq!(rows(&store, id).await[0].1, "pending");
    let again = store.claim_exports(LEASE, &[], 10).await.unwrap();
    assert_eq!(again.len(), 1);
    assert!(again[0].sent_before);
    // The stale claim settles nothing.
    store.dead_letter_export(&claims[0], "stale").await.unwrap();
    assert_eq!(rows(&store, id).await[0].1, "pending");
}

#[sqlx::test(migrations = "./migrations")]
async fn failing_and_hanging_receivers_touch_neither_runs_nor_each_other(pool: PgPool) {
    let store = Arc::new(PgStore::new(pool));
    let auth = test_auth(&store).await;
    let failing = destination(&store, &auth, "failing").await;
    let hanging = destination(&store, &auth, "hanging").await;
    let working = destination(&store, &auth, "working").await;
    let run_id = run_one_step(&store, &auth).await;
    let receiver = Arc::new(FakeReceiver::default());

    export_until(
        &store,
        &receiver,
        &[(working, "delivered"), (failing, "dead_letter")],
    )
    .await;
    assert_eq!(rows(&store, failing).await[0].2, 3);
    assert_eq!(rows(&store, hanging).await[0].1, "pending");
    let held = store.get_trace_destination(&auth, failing).await.unwrap();
    assert_eq!(held.last_error.as_deref(), Some("HTTP status 500"));
    assert_eq!(held.dead_letters, 1);
    let status: String = sqlx::query_scalar("SELECT status FROM workflow_runs WHERE id = $1")
        .bind(run_id.as_uuid())
        .fetch_one(store.pool())
        .await
        .unwrap();
    assert_eq!(status, "waiting_approval");

    let requeued = store
        .requeue_trace_exports(&auth, failing, now())
        .await
        .unwrap();
    assert_eq!(requeued, 1);
    assert_eq!(rows(&store, failing).await[0].1, "pending");
}

#[sqlx::test(migrations = "./migrations")]
async fn only_the_runs_own_tenant_receives_it(pool: PgPool) {
    let store = Arc::new(PgStore::new(pool));
    let auth = test_auth(&store).await;
    let other_tenant = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO tenants (id, kind, display_name, slug, source_provider, source_external_group_id) \
         VALUES ($1, 'group', 'Other', 'other', 'github', '42')",
    )
    .bind(other_tenant)
    .execute(store.pool())
    .await
    .unwrap();
    let other = AuthContext {
        tenant_id: other_tenant,
        ..auth.clone()
    };
    let theirs = destination(&store, &other, "working").await;
    let mine = destination(&store, &auth, "working").await;
    run_one_step(&store, &auth).await;
    assert_eq!(rows(&store, mine).await.len(), 1);

    assert_eq!(rows(&store, theirs).await, []);
    let visible = store.list_trace_destinations(&auth).await.unwrap();
    assert_eq!(visible.iter().map(|d| d.id).collect::<Vec<_>>(), [mine]);
    assert!(store.get_trace_destination(&auth, theirs).await.is_err());
    assert!(
        store
            .requeue_trace_exports(&auth, theirs, now())
            .await
            .is_err()
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn a_partial_success_settles_without_retry(pool: PgPool) {
    let store = Arc::new(PgStore::new(pool));
    let auth = test_auth(&store).await;
    let id = destination(&store, &auth, "rejected").await;
    run_one_step(&store, &auth).await;
    let receiver = Arc::new(FakeReceiver::default());

    export_until(&store, &receiver, &[(id, "delivered")]).await;
    // Retrying a partial success would resend the accepted spans up to
    // the attempt limit and dead-letter the row (#507).
    assert_eq!(receiver.calls_to(id), 1);
    let held = store.get_trace_destination(&auth, id).await.unwrap();
    assert_eq!(held.last_error.as_deref(), Some("receiver rejected spans"));
}

#[sqlx::test(migrations = "./migrations")]
async fn cancelling_a_run_while_its_destination_is_being_deleted_succeeds(pool: PgPool) {
    let store = Arc::new(PgStore::new(pool));
    let auth = test_auth(&store).await;
    let id = destination(&store, &auth, "working").await;
    let run_id = run_one_step(&store, &auth).await;

    // An uncommitted delete still shows the destination to a plain SELECT,
    // but a queued export would then fail its FK check on commit (#508).
    let mut delete_tx = store.pool().begin().await.unwrap();
    sqlx::query("DELETE FROM trace_destinations WHERE id = $1")
        .bind(id.as_uuid())
        .execute(&mut *delete_tx)
        .await
        .unwrap();

    let (other_store, other_auth) = (store.clone(), auth.clone());
    let cancel = tokio::spawn(async move {
        other_store
            .cancel_run_idempotent(
                &other_auth,
                &IdempotencyKey::parse("cancel-while-deleting").unwrap(),
                run_id,
                now(),
            )
            .await
    });
    tokio::time::timeout(std::time::Duration::from_secs(10), cancel)
        .await
        .expect("cancel blocked on the uncommitted delete")
        .unwrap()
        .unwrap();
    delete_tx.commit().await.unwrap();

    let status: String = sqlx::query_scalar("SELECT status FROM workflow_runs WHERE id = $1")
        .bind(run_id.as_uuid())
        .fetch_one(store.pool())
        .await
        .unwrap();
    assert_eq!(status, "cancelled");
}

#[sqlx::test(migrations = "./migrations")]
async fn settling_an_export_while_its_destination_is_being_deleted_does_not_deadlock(pool: PgPool) {
    let store = Arc::new(PgStore::new(pool));
    let auth = test_auth(&store).await;
    let id = destination(&store, &auth, "working").await;
    run_one_step(&store, &auth).await;
    let claims = store.claim_exports(LEASE, &[], 10).await.unwrap();
    assert_eq!(claims.len(), 1);

    // The open transaction holds the outbox row; the delete locks the
    // destination and then waits on the cascade, and the settle must take
    // the destination lock first, not the outbox row (#509: the opposite
    // order deadlocked with 40P01).
    let mut held = store.pool().begin().await.unwrap();
    sqlx::query("UPDATE trace_exports SET updated_at = NOW() WHERE destination_id = $1")
        .bind(id.as_uuid())
        .execute(&mut *held)
        .await
        .unwrap();

    let (delete_store, delete_auth) = (store.clone(), auth.clone());
    let delete = tokio::spawn(async move {
        delete_store
            .delete_trace_destination(&delete_auth, id)
            .await
    });
    let (settle_store, claim) = (store.clone(), claims.into_iter().next().unwrap());
    let settle =
        tokio::spawn(async move { settle_store.mark_export_delivered(&claim, None).await });
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    held.commit().await.unwrap();

    let ten_seconds = std::time::Duration::from_secs(10);
    tokio::time::timeout(ten_seconds, delete)
        .await
        .expect("delete deadlocked")
        .unwrap()
        .unwrap();
    tokio::time::timeout(ten_seconds, settle)
        .await
        .expect("settle deadlocked")
        .unwrap()
        .unwrap();
    assert!(store.get_trace_destination(&auth, id).await.is_err());
}

#[sqlx::test(migrations = "./migrations")]
async fn only_the_destinations_the_workflow_names_receive_a_run(pool: PgPool) {
    let store = Arc::new(PgStore::new(pool));
    let auth = test_auth(&store).await;
    let named = destination(&store, &auth, "working").await;
    let unnamed = destination(&store, &auth, "other").await;
    let run_id = run_naming(&store, &auth, &["working"]).await;
    store
        .cancel_run_idempotent(
            &auth,
            &IdempotencyKey::parse("cancel").unwrap(),
            run_id,
            now(),
        )
        .await
        .unwrap();

    let units: Vec<String> = rows(&store, named).await.into_iter().map(|r| r.0).collect();
    assert_eq!(units, ["attempt", "run"]);
    assert_eq!(rows(&store, unnamed).await, []);
}

#[sqlx::test(migrations = "./migrations")]
async fn a_workflow_naming_no_destination_sends_nothing(pool: PgPool) {
    let store = Arc::new(PgStore::new(pool));
    let auth = test_auth(&store).await;
    let id = destination(&store, &auth, "working").await;
    run_naming(&store, &auth, &[]).await;

    assert_eq!(rows(&store, id).await, []);
}

#[sqlx::test(migrations = "./migrations")]
async fn an_inline_run_naming_a_missing_destination_is_refused(pool: PgPool) {
    let store = Arc::new(PgStore::new(pool));
    let auth = test_auth(&store).await;
    let refused = store
        .create_run_idempotent(
            &auth,
            &IdempotencyKey::parse("typo").unwrap(),
            &base_req("walking-skeleton", &skeleton(&["typo"])),
            now(),
        )
        .await;

    assert!(
        matches!(&refused, Err(RunStoreError::UnknownTraceDestinations { names }) if names == "typo"),
        "{refused:?}"
    );
}

fn saved(destinations: &[&str]) -> (String, Sha256Hex) {
    let yaml = skeleton(destinations);
    let def = factory_dsl::parse_and_validate(&yaml).unwrap();
    let sha = Sha256Hex::parse(&factory_dsl::canonical_sha256(&def).unwrap()).unwrap();
    (yaml, sha)
}

async fn save(
    store: &PgStore,
    auth: &AuthContext,
    destinations: &[&str],
) -> Result<WorkflowId, RunStoreError> {
    let (workflow_yaml, workflow_sha256) = saved(destinations);
    let request = CreateWorkflowRequest {
        name: "walking-skeleton".to_owned(),
        description: String::new(),
        workflow_yaml,
        workflow_sha256,
        layout: None,
    };
    let key = IdempotencyKey::parse(&format!("save-{}", destinations.join("-"))).unwrap();
    store
        .create_workflow_idempotent(auth, &key, &request, now())
        .await
        .map(|outcome| outcome.into_inner().workflow.id)
}

#[sqlx::test(migrations = "./migrations")]
async fn a_destination_a_saved_workflow_names_cannot_be_deleted(pool: PgPool) {
    let store = Arc::new(PgStore::new(pool));
    let auth = test_auth(&store).await;
    let id = destination(&store, &auth, "working").await;
    assert!(matches!(
        save(&store, &auth, &["typo"]).await,
        Err(RunStoreError::UnknownTraceDestinations { .. })
    ));
    let workflow_id = save(&store, &auth, &["working"]).await.unwrap();

    let deleted = store.delete_trace_destination(&auth, id).await;
    assert!(matches!(
        deleted,
        Err(TraceDestinationError::InUse { workflows }) if workflows == "walking-skeleton"
    ));

    // Only the latest revision counts.
    let (workflow_yaml, workflow_sha256) = saved(&[]);
    let revision = CreateWorkflowRevisionRequest {
        name: "walking-skeleton".to_owned(),
        workflow_yaml,
        workflow_sha256,
        layout: None,
        expected_revision: None,
    };
    store
        .create_workflow_revision_idempotent(
            &auth,
            workflow_id,
            &IdempotencyKey::parse("drop").unwrap(),
            &revision,
            now(),
        )
        .await
        .unwrap();
    store.delete_trace_destination(&auth, id).await.unwrap();
}
