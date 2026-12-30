//! Trace endpoints (#266): tenant isolation, and who may change retention.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use axum::http::Method;
use common::driver::{Call, WORKFLOW, world};
use serde_json::{Value, json};
use sqlx::PgPool;
use uuid::Uuid;

#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn traces_belong_to_their_tenant_and_retention_to_its_admins(pool: PgPool) {
    let w = world(pool, |_| {}).await;
    let send = |method: Method, uri: String, token: String, body: Option<Value>| {
        let router = w.router.clone();
        async move {
            let mut call = Call::new(method, uri, &token);
            call.body = body.map(|body| body.to_string());
            call.send(&router).await
        }
    };

    let run = json!({
        "repo_url": "https://github.com/org/repo.git",
        "base_commit_sha": "0123456789abcdef0123456789abcdef01234567",
        "prompt": "trace me",
        "workflow_yaml": WORKFLOW,
    });
    let (status, body) = send(
        Method::POST,
        "/v1/runs".to_owned(),
        w.admin.clone(),
        Some(run),
    )
    .await;
    assert_eq!(status, 201, "{body}");
    let id: Uuid = body["id"].as_str().unwrap().parse().unwrap();

    for path in ["trace", "spans"] {
        let uri = format!("/v1/runs/{id}/{path}");
        let (status, body) = send(Method::GET, uri.clone(), w.admin.clone(), None).await;
        assert_eq!(status, 200, "{path}: {body}");
        let (status, body) = send(Method::GET, uri, w.member.clone(), None).await;
        assert_eq!(status, 404, "{path}: {body}");
    }
    let stream = format!("/v1/runs/{id}/spans/stream");
    let (status, _) = send(Method::GET, stream, w.member.clone(), None).await;
    assert_eq!(status, 404);

    let settings = "/v1/trace-settings".to_owned();
    let (status, body) = send(Method::GET, settings.clone(), w.admin.clone(), None).await;
    assert_eq!((status, &body["retention_days"]), (200, &json!(90)));
    // The role is checked before the input.
    for days in [30, 0] {
        let change = json!({ "retention_days": days });
        let (status, _) = send(
            Method::PUT,
            settings.clone(),
            w.member.clone(),
            Some(change),
        )
        .await;
        assert_eq!(status, 403);
    }
    for days in [0, 3651] {
        let change = json!({ "retention_days": days });
        let (status, _) = send(Method::PUT, settings.clone(), w.admin.clone(), Some(change)).await;
        assert_eq!(status, 422, "{days}");
    }
    let change = json!({ "retention_days": 7 });
    let (status, _) = send(Method::PUT, settings.clone(), w.admin.clone(), Some(change)).await;
    assert_eq!(status, 200);
    // One tenant's retention is not another's.
    let (_, mine) = send(Method::GET, settings.clone(), w.admin.clone(), None).await;
    let (_, theirs) = send(Method::GET, settings, w.member.clone(), None).await;
    assert_eq!(
        (&mine["retention_days"], &theirs["retention_days"]),
        (&json!(7), &json!(90))
    );
}
