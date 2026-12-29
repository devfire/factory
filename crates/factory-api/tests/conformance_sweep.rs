//! Drives each documented operation into the outcomes the other suites do not
//! reach: every refusal, storage failure, overload and timeout, plus the
//! success and domain-error paths without a scenario elsewhere. Responses are
//! checked by the conforming router; the statuses asserted here keep each
//! request honest about what it provokes.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod common;

use std::time::Duration;

use axum::Router;
use axum::http::Method;
use common::conformance::Spec;
use common::driver::{Call, call, documents, valid_body, world};
use factory_api::middleware::LoginRateLimiter;
use serde_json::{Value, json};
use sqlx::PgPool;
use uuid::Uuid;

/// Refusals that only an existing resource provokes; the scenarios cover them.
const NEEDS_A_RESOURCE: [(&str, u16); 9] = [
    // Only a `workflow_id` filter names something that can be missing.
    ("stream_runs", 404),
    ("switch_tenant", 403),
    ("resolve_repository_ref", 403),
    ("create_run", 403),
    ("decide_approval", 403),
    ("create_work_item", 403),
    ("update_work_item", 403),
    ("cancel_work_item", 403),
    ("retry_work_item", 403),
];

#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn every_documented_refusal(pool: PgPool) {
    let w = world(pool, |_| {}).await;
    let disabled = {
        let mut state = w.state.clone();
        state.config.local_login_enabled = false;
        common::build_router(state)
    };
    let mut mismatches = Vec::new();
    let spec = Spec::checked_in();
    // Methods each path serves, to pick one it does not for the 405 case.
    let mut path_methods: std::collections::HashMap<&str, Vec<Method>> =
        std::collections::HashMap::new();
    for op in spec.operations() {
        path_methods.entry(op.path).or_default().push(op.method.clone());
    }
    for op in spec.operations() {
        let admin = call(
            &op,
            &w.admin,
            w.admin_tenant,
            Uuid::new_v4(),
            Uuid::new_v4(),
        );
        let public = op.value["security"].as_array().is_none_or(|s| {
            s.iter()
                .all(|r| r.as_object().is_some_and(serde_json::Map::is_empty))
        });
        for status in [400_u16, 401, 403, 404, 405, 413, 415, 422] {
            // 405 is undocumented by design (axum answers it for every path),
            // so it runs for every operation; the rest only when documented.
            if status != 405 && (!documents(&op, status) || NEEDS_A_RESOURCE.contains(&(op.id, status))) {
                continue;
            }
            let mut request = admin.clone();
            let mut router = &w.router;
            match status {
                400 if op.path.contains('{') => {
                    // Not UTF-8 once decoded, so it parses as nothing.
                    let start = op.path.find('{').unwrap();
                    let index = op.path[..start].matches('/').count();
                    let (path, query) = request.uri.split_once('?').unwrap_or((&request.uri, ""));
                    let mut segments: Vec<&str> = path.split('/').collect();
                    segments[index] = "%FF";
                    request.uri = format!("{}?{query}", segments.join("/"));
                }
                400 if op.id == "github_webhook" => {
                    let bad = "{".to_owned();
                    request.headers = vec![
                        ("x-github-delivery", Uuid::new_v4().to_string()),
                        ("x-github-event", "issues".to_owned()),
                        (
                            "x-hub-signature-256",
                            common::driver::sign_github_webhook(bad.as_bytes()),
                        ),
                    ];
                    request.body = Some(bad);
                }
                400 if request.body.is_some() => request.body = Some("{".to_owned()),
                400 => request.uri.push_str("?bogus=1"),
                // Public routes answer 401 to bad credentials / bad HMAC.
                401 if op.id == "github_webhook" => {
                    request.headers = vec![
                        ("x-github-delivery", Uuid::new_v4().to_string()),
                        ("x-github-event", "issues".to_owned()),
                        ("x-hub-signature-256", "sha256=00".to_owned()),
                    ];
                }
                401 if public => {
                    request.body = Some(
                        json!({ "username": "admin", "password": "wrong password!" }).to_string(),
                    );
                }
                401 => request.token = None,
                403 if public => request
                    .headers
                    .push(("origin", "https://evil.example".to_owned())),
                403 => {
                    request = call(
                        &op,
                        &w.member,
                        w.member_tenant,
                        w.admin_user,
                        Uuid::new_v4(),
                    );
                }
                404 if matches!(
                    op.id,
                    "local_token" | "list_local_users" | "create_local_user" | "change_password"
                ) =>
                {
                    router = &disabled;
                }
                // Another tenant's id, an unknown kind, or a filter naming nothing.
                404 if op.path.contains("{tenant_id}") => {
                    request = call(
                        &op,
                        &w.admin,
                        Uuid::new_v4(),
                        Uuid::new_v4(),
                        Uuid::new_v4(),
                    );
                }
                404 if op.path.contains("{kind}") => {
                    request.uri = request
                        .uri
                        .replace("/openrouter/", "/nope/")
                        .replace("/bedrock/", "/nope/");
                }
                404 if op.id == "list_runs" => {
                    request.uri = format!("{}?workflow_id={}", request.uri, Uuid::new_v4());
                }
                404 if op.id == "create_run" => {
                    let mut body = valid_body(op.id);
                    body.as_object_mut().unwrap().remove("repo_url");
                    body["repository_id"] = json!(Uuid::new_v4());
                    request.body = Some(body.to_string());
                }
                404 => {}
                413 if op.path.starts_with("/webhooks/") => {
                    request.body =
                        Some("a".repeat(factory_api::webhook_verify::MAX_WEBHOOK_BODY_BYTES + 1));
                }
                413 => request.body = Some("a".repeat(256 * 1024 + 1)),
                405 => {
                    // A method the path does not serve: the router must answer
                    // 405 (the conforming router skips undocumented 405s).
                    let served = path_methods.get(op.path).cloned().unwrap_or_default();
                    for candidate in [
                        Method::GET,
                        Method::POST,
                        Method::PUT,
                        Method::PATCH,
                        Method::DELETE,
                    ] {
                        if !served.contains(&candidate) {
                            request.method = candidate;
                            break;
                        }
                    }
                }
                // Schema-invalid JSON data (valid syntax, wrong shape) is a
                // 422 from ApiJson; query-only 422s are covered elsewhere.
                // A JSON string, not an array: serde reads [] as an
                // all-default struct.
                422 if request.body.is_some() => {
                    request.body = Some("\"not an object\"".to_owned());
                }
                422 => continue,
                _ => request
                    .headers
                    .push(("content-type", "text/plain".to_owned())),
            }
            let (got, body) = request.send(router).await;
            if got != status {
                mismatches.push(format!("{} wanted {status}, got {got}: {body}", op.id));
            }
        }
    }
    assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
}

/// Breaks storage while sessions still resolve: every table that resolution
/// does not read is gone, the others refuse writes, and local accounts and
/// tenants keep only the columns resolution reads.
async fn break_storage(pool: &PgPool) {
    sqlx::raw_sql(
        "DO $$
         DECLARE
           t text;
           c text;
           kept text[] := ARRAY['sessions', 'users', 'identities', 'tenants',
                               'tenant_memberships', 'local_credentials'];
         BEGIN
           FOR t IN SELECT tablename FROM pg_tables
                    WHERE schemaname = 'public' AND tablename <> ALL(kept)
           LOOP EXECUTE format('ALTER TABLE %I RENAME TO %I', t, t || '_gone'); END LOOP;
           CREATE FUNCTION refuse() RETURNS trigger LANGUAGE plpgsql
             AS 'BEGIN RAISE EXCEPTION ''injected storage failure''; END';
           FOREACH t IN ARRAY kept LOOP
             EXECUTE format('CREATE TRIGGER refuse BEFORE INSERT OR UPDATE OR DELETE ON %I
                             FOR EACH STATEMENT EXECUTE FUNCTION refuse()', t);
           END LOOP;
           FOR t, c IN SELECT table_name, column_name FROM information_schema.columns
                    WHERE table_schema = 'public'
                      AND ((table_name = 'local_credentials'
                            AND column_name NOT IN ('user_id', 'disabled_at'))
                        OR (table_name = 'identities'
                            AND column_name NOT IN ('user_id', 'provider', 'external_login'))
                        OR (table_name = 'tenants'
                            AND column_name NOT IN ('id', 'slug')))
           LOOP EXECUTE format('ALTER TABLE %I RENAME %I TO %I', t, c, c || '_gone');
           END LOOP;
         END $$;",
    )
    .execute(pool)
    .await
    .unwrap();
}

#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn every_documented_storage_failure(pool: PgPool) {
    let w = world(pool, |_| {}).await;
    // A second member, so member changes get as far as writing.
    let mut add = Call::new(
        Method::POST,
        format!("/v1/tenants/{}/memberships", w.admin_tenant),
        &w.admin,
    );
    add.body =
        Some(json!({ "provider": "github", "subject": "333", "role": "member" }).to_string());
    let (status, body) = add.send(&w.router).await;
    assert_eq!(status, 201, "{body}");
    break_storage(&w.pool).await;
    let mut mismatches = Vec::new();
    for op in Spec::checked_in().operations() {
        // The rest are still sent: the router rejects an undocumented 500.
        let mut request = call(&op, &w.admin, w.admin_tenant, w.member_user, Uuid::new_v4());
        if op.id == "switch_tenant" {
            request.body = Some(json!({ "slug": w.admin_tenant.to_string() }).to_string());
        }
        let (got, body) = request.send(&w.router).await;
        if documents(&op, 500) && got != 500 {
            mismatches.push(format!("{} wanted 500, got {got}: {body}", op.id));
        }
    }
    assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
}

/// Makes every query on `table` hang until the guard is dropped.
async fn lock(pool: &PgPool, table: &str) -> sqlx::Transaction<'static, sqlx::Postgres> {
    let mut tx = pool.begin().await.unwrap();
    sqlx::query(&format!("LOCK TABLE {table} IN ACCESS EXCLUSIVE MODE"))
        .execute(&mut *tx)
        .await
        .unwrap();
    tx
}

/// Fills a pool of `slots` with requests stuck on a locked table, asserts
/// `probe` is shed with `503`, then that the stuck ones end in `504`.
async fn overload(router: &Router, stuck: &Call, slots: usize, probe: &Call) {
    let held: Vec<_> = (0..slots)
        .map(|_| {
            let (router, call) = (router.clone(), stuck.clone());
            tokio::spawn(async move { call.send(&router).await })
        })
        .collect();
    tokio::time::sleep(Duration::from_millis(300)).await;
    let (status, body) = probe.send(router).await;
    assert_eq!(status, 503, "{}: {body}", probe.uri);
    for request in held {
        let (status, body) = request.await.unwrap();
        assert_eq!(status, 504, "{}: {body}", stuck.uri);
    }
}

fn anonymous(uri: &str, body: &Value) -> Call {
    let mut call = Call::new(Method::POST, uri, "");
    call.token = None;
    call.body = Some(body.to_string());
    call
}

#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn overload_and_timeouts(pool: PgPool) {
    let w = world(pool, |state| {
        state.config.max_concurrency = 1;
        state.config.request_timeout = Duration::from_secs(1);
    })
    .await;
    let code = anonymous("/auth/device/code", &json!(null));
    let code = Call { body: None, ..code };
    let poll = anonymous("/auth/device/token", &valid_body("device_token"));
    let login = anonymous("/auth/local/token", &valid_body("local_token"));

    let guard = lock(&w.pool, "oauth_device_codes").await;
    tokio::join!(
        // Issuance has its own pool of four and a fixed five-second budget.
        overload(&w.router, &code, 4, &code),
        overload(&w.router, &poll, 1, &poll),
    );
    guard.rollback().await.unwrap();
    // Those five spent the per-address budget of five a minute.
    assert_eq!(code.send(&w.router).await.0, 429);

    let guard = lock(&w.pool, "skills").await;
    let skills = Call::new(Method::GET, "/v1/skills", &w.admin);
    // Cross-route probe: with one slot, `/v1/mcp-servers` must be shed while
    // `/v1/skills` holds it — the pool is shared across routes, not per route.
    let probe = Call::new(Method::GET, "/v1/mcp-servers", &w.admin);
    overload(&w.router, &skills, 1, &probe).await;
    guard.rollback().await.unwrap();

    let guard = lock(&w.pool, "local_credentials").await;
    overload(&w.router, &login, 4, &login).await;
    guard.rollback().await.unwrap();
}

#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn password_attempts_are_limited(pool: PgPool) {
    let w = world(pool, |_| {}).await;
    let mut state = w.state.clone();
    state.config.login_limiter = LoginRateLimiter::new(1, Vec::new());
    let router = common::build_router(state);

    let login = anonymous("/auth/local/token", &valid_body("local_token"));
    assert_eq!(login.send(&router).await.0, 200);
    assert_eq!(login.send(&router).await.0, 429);
    let mut change = Call::new(Method::PUT, "/v1/me/password", &w.admin);
    change.body = Some(valid_body("change_password").to_string());
    assert_eq!(change.send(&router).await.0, 429);
}
