//! `/v1` parity with the Web UI: the run event stream, runs by workflow,
//! workflow conversion, inline snapshots and `SKILL.md` parsing.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use axum::http::StatusCode;
use factory_api::ApiState;
use factory_api::auth::hash_session_token;
use factory_api::client::{ClientError, ConvertOutcome, FactoryClient, RunStreamMessage};
use factory_api::dto::{ConvertWorkflowApiRequest, CreateRunApiRequest, CreateWorkflowApiRequest};
use factory_api::services::stream::{SSE_REVALIDATE_INTERVAL, SessionRef, StreamHub};
use factory_core::events::{BroadcastEventBus, ChangeEvent};
use factory_core::ids::{IdempotencyKey, RunId, Sha256Hex};
use secrecy::SecretString;
use sqlx::PgPool;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

const WORKFLOW: &str =
    "version: \"1\"\nname: parity\nstart_at: Done\nstates:\n  Done:\n    type: succeed\n";

struct Server {
    url: String,
    state: ApiState,
    bus: BroadcastEventBus,
    pool: PgPool,
}

impl Server {
    async fn start(pool: PgPool, configure: impl FnOnce(&mut ApiState)) -> Self {
        let mut state = common::api_state_pg(common::pg_store(pool.clone()), false).await;
        let bus = BroadcastEventBus::default();
        state.streams = StreamHub::new(Arc::new(bus.clone()), CancellationToken::new());
        configure(&mut state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let router = common::build_router(state.clone());
        tokio::spawn(async move { axum::serve(listener, router).await });
        Self {
            url,
            state,
            bus,
            pool,
        }
    }

    fn client(&self, token: &str) -> FactoryClient {
        FactoryClient::new(&self.url, SecretString::from(token)).unwrap()
    }

    fn alice(&self) -> FactoryClient {
        self.client(common::ALICE_TOKEN)
    }

    fn bob(&self) -> FactoryClient {
        self.client(common::BOB_TOKEN)
    }

    /// Appends an event the way the store does, then wakes subscribers.
    async fn append_event(&self, run_id: Uuid, event_type: &str, status: Option<&str>) {
        let (seq, tenant_id): (i64, Uuid) = sqlx::query_as(
            "UPDATE workflow_runs SET next_event_seq = next_event_seq + 1, \
             status = COALESCE($2, status) \
             WHERE id = $1 RETURNING next_event_seq - 1, tenant_id",
        )
        .bind(run_id)
        .bind(status)
        .fetch_one(&self.pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO run_events (seq, run_id, event_type, payload_json, created_at) \
             VALUES ($1, $2, $3, '{}'::jsonb, $4)",
        )
        .bind(seq)
        .bind(run_id)
        .bind(event_type)
        .bind(common::fixed_now())
        .execute(&self.pool)
        .await
        .unwrap();
        self.bus.publish(ChangeEvent::Run {
            tenant_id,
            run_id: RunId::from_uuid(run_id),
            seq,
        });
    }
}

fn inline_run() -> CreateRunApiRequest {
    serde_json::from_value(serde_json::json!({
        "repo_url": "https://github.com/org/repo.git",
        "base_commit_sha": "0123456789abcdef0123456789abcdef01234567",
        "prompt": "hello",
        "workflow_yaml": WORKFLOW,
    }))
    .unwrap()
}

fn key(value: &str) -> IdempotencyKey {
    IdempotencyKey::parse(value).unwrap()
}

async fn next(
    stream: &mut factory_api::client::RunEventStream<'_>,
) -> Result<Option<RunStreamMessage>, ClientError> {
    tokio::time::timeout(Duration::from_secs(10), stream.next())
        .await
        .expect("stream stalled")
}

async fn next_event(stream: &mut factory_api::client::RunEventStream<'_>) -> (i64, String) {
    match next(stream).await.unwrap() {
        Some(RunStreamMessage::Event(event)) => (event.seq, event.event_type),
        other => panic!("expected an event, got {other:?}"),
    }
}

fn status_of<T: std::fmt::Debug>(result: Result<T, ClientError>) -> StatusCode {
    match result {
        Err(ClientError::Api { status, .. }) => status,
        other => panic!("expected an API refusal, got {other:?}"),
    }
}

#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn run_stream_follows_resumes_and_is_tenant_scoped(pool: PgPool) {
    // One request slot and a short request timeout: neither may apply to an
    // open stream.
    let server = Server::start(pool, |state| {
        state.config.max_concurrency = 1;
        state.config.request_timeout = Duration::from_millis(500);
    })
    .await;
    let alice = server.alice();
    let run = alice.create_run(&key("s1"), &inline_run()).await.unwrap();

    let mut stream = alice.stream_run_events(run.id, None).await.unwrap();
    let (first, _) = next_event(&mut stream).await;

    tokio::time::sleep(Duration::from_millis(800)).await;
    alice.get_run_detail(run.id).await.unwrap();
    server.append_event(run.id, "step_logged", None).await;
    let mut last = first;
    loop {
        let (seq, event_type) = next_event(&mut stream).await;
        assert!(seq > last);
        last = seq;
        if event_type == "step_logged" {
            break;
        }
    }

    server
        .append_event(run.id, "run_succeeded", Some("succeeded"))
        .await;
    assert_eq!(
        next_event(&mut stream).await,
        (last + 1, "run_succeeded".to_owned())
    );
    match next(&mut stream).await.unwrap() {
        Some(RunStreamMessage::Done(done)) => assert_eq!(done.seq, last + 1),
        other => panic!("expected done, got {other:?}"),
    }
    assert!(next(&mut stream).await.unwrap().is_none());

    // Resume by sequence number, by query and by `Last-Event-ID`.
    let mut resumed = alice.stream_run_events(run.id, Some(last)).await.unwrap();
    assert_eq!(next_event(&mut resumed).await.0, last + 1);
    let body = reqwest::Client::new()
        .get(format!(
            "{}/v1/runs/{}/events/stream?after_seq=0",
            server.url, run.id
        ))
        .bearer_auth(common::ALICE_TOKEN)
        .header("Last-Event-ID", last.to_string())
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert_eq!(body.matches("event: run_event").count(), 1, "{body}");
    assert!(body.contains("event: done"), "{body}");

    let bob = server.bob();
    let refused = bob.stream_run_events(run.id, None).await;
    assert_eq!(status_of(refused.map(|_| ())), StatusCode::NOT_FOUND);
    let stranger = server.client("not-a-session");
    let refused = stranger.stream_run_events(run.id, None).await;
    assert_eq!(status_of(refused.map(|_| ())), StatusCode::UNAUTHORIZED);
    let refused = alice.stream_run_events(run.id, Some(-1)).await;
    assert_eq!(
        status_of(refused.map(|_| ())),
        StatusCode::UNPROCESSABLE_ENTITY
    );
}

#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn run_stream_is_bounded_and_ends_on_shutdown(pool: PgPool) {
    let server = Server::start(pool, |_| {}).await;
    let alice = server.alice();
    let run = alice.create_run(&key("s1"), &inline_run()).await.unwrap();
    let url = format!("{}/v1/runs/{}/events/stream", server.url, run.id);
    let open = || {
        reqwest::Client::new()
            .get(&url)
            .bearer_auth(common::ALICE_TOKEN)
            .send()
    };

    let mut held = Vec::new();
    for _ in 0..factory_api::services::stream::MAX_SSE_PER_SESSION {
        let response = open().await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()["content-type"], "text/event-stream");
        held.push(response);
    }
    assert_eq!(
        open().await.unwrap().status(),
        StatusCode::SERVICE_UNAVAILABLE
    );

    // The budget is the one the cookie streams draw from: permits taken
    // directly from it count against `/v1`.
    let auth = common::seeded_auth_for(&server.state, "111", "alice").await;
    let others: Vec<_> = (0..(factory_api::services::stream::MAX_SSE_PER_TENANT - held.len()))
        .map(|i| {
            let session = SessionRef(hash_session_token(&format!("browser-{i}")));
            server
                .state
                .streams
                .quota
                .try_acquire(&auth, &session)
                .unwrap()
        })
        .collect();
    held.pop();
    drop(others);

    server.state.streams.shutdown.cancel();
    for response in held {
        let body = tokio::time::timeout(Duration::from_secs(10), response.text())
            .await
            .expect("shutdown must end the stream")
            .unwrap();
        assert!(!body.contains("event: done"), "{body}");
    }
}

#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn run_stream_ends_once_the_bearer_session_is_revoked(pool: PgPool) {
    let server = Server::start(pool, |_| {}).await;
    let alice = server.alice();
    let run = alice.create_run(&key("s1"), &inline_run()).await.unwrap();
    let mut stream = alice.stream_run_events(run.id, None).await.unwrap();
    next_event(&mut stream).await;

    server
        .state
        .identity_store
        .revoke_session(
            &hash_session_token(common::ALICE_TOKEN),
            common::fixed_now(),
        )
        .await
        .unwrap();
    // Let the stream park before moving the clock to its next check.
    tokio::time::sleep(Duration::from_millis(200)).await;
    tokio::time::pause();
    tokio::time::advance(SSE_REVALIDATE_INTERVAL).await;
    tokio::time::resume();

    // The server closes the stream; reconnecting is refused.
    let error = loop {
        match next(&mut stream).await {
            Ok(Some(RunStreamMessage::Event(_))) => {}
            other => break other,
        }
    };
    assert_eq!(status_of(error), StatusCode::UNAUTHORIZED);
}

#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn runs_filter_by_workflow_and_snapshots_are_tenant_scoped(pool: PgPool) {
    let server = Server::start(pool, |_| {}).await;
    let alice = server.alice();
    let bob = server.bob();
    let workflow = alice
        .create_workflow(
            &key("w1"),
            &CreateWorkflowApiRequest {
                workflow_yaml: WORKFLOW.to_owned(),
                description: String::new(),
                layout: None,
            },
        )
        .await
        .unwrap()
        .workflow;
    let saved: CreateRunApiRequest = serde_json::from_value(serde_json::json!({
        "repo_url": "https://github.com/org/repo.git",
        "base_commit_sha": "0123456789abcdef0123456789abcdef01234567",
        "prompt": "saved",
        "workflow_id": workflow.id,
    }))
    .unwrap();
    let first = alice.create_run(&key("r1"), &saved).await.unwrap();
    let second = alice.create_run(&key("r2"), &saved).await.unwrap();
    let inline = alice.create_run(&key("r3"), &inline_run()).await.unwrap();

    let ids = |list: factory_api::dto::RunListResponse| -> Vec<Uuid> {
        list.runs.into_iter().map(|r| r.id).collect()
    };
    let mut filtered = ids(alice.list_runs(None, Some(workflow.id)).await.unwrap());
    filtered.sort();
    let mut expected = vec![first.id, second.id];
    expected.sort();
    assert_eq!(filtered, expected);
    assert_eq!(
        ids(alice.list_runs(Some(1), Some(workflow.id)).await.unwrap()).len(),
        1
    );
    assert_eq!(ids(alice.list_runs(None, None).await.unwrap()).len(), 3);
    assert_eq!(
        status_of(bob.list_runs(None, Some(workflow.id)).await),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        status_of(alice.list_runs(None, Some(Uuid::new_v4())).await),
        StatusCode::NOT_FOUND
    );

    let sha = Sha256Hex::parse(&inline.workflow_sha256).unwrap();
    let snapshot = alice.get_workflow_snapshot(&sha, None).await.unwrap();
    assert_eq!(snapshot.name, "parity");
    assert_eq!(snapshot.workflow_yaml, WORKFLOW);
    assert_eq!(snapshot.runs.len(), 3);
    assert_eq!(
        alice
            .get_workflow_snapshot(&sha, Some(1))
            .await
            .unwrap()
            .runs
            .len(),
        1
    );
    assert_eq!(
        status_of(bob.get_workflow_snapshot(&sha, None).await),
        StatusCode::NOT_FOUND
    );
    let malformed = reqwest::Client::new()
        .get(format!("{}/v1/workflows/snapshots/nonsense", server.url))
        .bearer_auth(common::ALICE_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(malformed.status(), StatusCode::NOT_FOUND);
}

#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn drafts_convert_both_ways_and_skills_parse(pool: PgPool) {
    let server = Server::start(pool, |_| {}).await;
    let alice = server.alice();
    let convert = |yaml: Option<&str>, def: Option<serde_json::Value>| ConvertWorkflowApiRequest {
        yaml: yaml.map(str::to_owned),
        def,
    };

    let ConvertOutcome::Converted(from_yaml) = alice
        .convert_workflow(&convert(Some(WORKFLOW), None))
        .await
        .unwrap()
    else {
        panic!("valid YAML must convert");
    };
    assert!(from_yaml.yaml.is_none());
    let def = serde_json::to_value(&from_yaml.def).unwrap();
    let ConvertOutcome::Converted(from_def) = alice
        .convert_workflow(&convert(None, Some(def.clone())))
        .await
        .unwrap()
    else {
        panic!("a definition must convert back");
    };
    assert_eq!(from_def.canonical_sha256, from_yaml.canonical_sha256);
    assert!(from_def.yaml.unwrap().contains("name: parity"));

    // A half-built draft is refused but still converted.
    let mut broken = def;
    broken["start_at"] = "Missing".into();
    let ConvertOutcome::Rejected(rejected) = alice
        .convert_workflow(&convert(None, Some(broken)))
        .await
        .unwrap()
    else {
        panic!("a dangling start_at must be refused");
    };
    assert_eq!(rejected.problem.status, 422);
    assert!(rejected.def.is_some() && rejected.yaml.is_some());

    assert_eq!(
        status_of(alice.convert_workflow(&convert(None, None)).await),
        StatusCode::BAD_REQUEST
    );

    let parsed = alice
        .parse_skill("---\nname: a-skill\ndescription: D\n---\n# Body\n".to_owned())
        .await
        .unwrap();
    assert_eq!(parsed.name, "a-skill");
    assert!(parsed.markdown.contains("# Body"));
    assert_eq!(
        status_of(alice.parse_skill("no frontmatter".to_owned()).await),
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(
        status_of(
            server
                .client("not-a-session")
                .parse_skill("x".to_owned())
                .await
        ),
        StatusCode::UNAUTHORIZED
    );
}

#[expect(
    clippy::disallowed_methods,
    reason = "a fake server, not a product route"
)]
#[tokio::test]
async fn client_stream_reconnects_from_the_last_delivered_event() {
    let app = axum::Router::new().route(
        "/v1/runs/{run_id}/events/stream",
        axum::routing::get(
            |axum::extract::RawQuery(query): axum::extract::RawQuery| async move {
                let id = Uuid::nil();
                let body = if query.as_deref() == Some("after_seq=0") {
                    // Dropped after one event, before the run finished.
                    format!(
                        "event: run_event\ndata: {{\"seq\":1,\"run_id\":\"{id}\",\
                         \"event_type\":\"run_created\",\"payload_json\":{{}},\
                         \"created_at\":\"2026-12-16T12:00:00Z\"}}\n\n"
                    )
                } else {
                    assert_eq!(query.as_deref(), Some("after_seq=1"));
                    format!("event: done\ndata: {{\"run_id\":\"{id}\",\"seq\":1}}\n\n")
                };
                ([("content-type", "text/event-stream")], body)
            },
        ),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await });

    let client = FactoryClient::new(&url, SecretString::from("t")).unwrap();
    let mut stream = client.stream_run_events(Uuid::nil(), None).await.unwrap();
    assert_eq!(next_event(&mut stream).await.0, 1);
    assert!(matches!(
        next(&mut stream).await.unwrap(),
        Some(RunStreamMessage::Done(_))
    ));
}
