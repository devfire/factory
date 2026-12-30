//! `/auth/device/*` and `/v1/auth/*` on the standalone API router.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::net::SocketAddr;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::ConnectInfo;
use axum::http::{HeaderMap, Request, StatusCode, header};
use chrono::{DateTime, Utc};
use factory_api::auth::hash_session_token;
use factory_api::{ApiState, IpCidr};
use factory_core::identity::{ExternalIdentity, GroupSync, SessionKind, TenantRole};
use factory_core::ports::Clock;
use secrecy::ExposeSecret;
use serde_json::{Value, json};
use tower::ServiceExt;

use common::{ALICE_TOKEN, BOB_TOKEN, fixed_now};

struct TestClock(Mutex<DateTime<Utc>>);

impl TestClock {
    fn advance_secs(&self, secs: i64) {
        *self.0.lock().unwrap() += chrono::Duration::seconds(secs);
    }
}

impl Clock for TestClock {
    fn now(&self) -> DateTime<Utc> {
        *self.0.lock().unwrap()
    }
}

/// State whose identity store is in memory; no Postgres is touched.
fn state() -> (ApiState, Arc<TestClock>) {
    let clock = Arc::new(TestClock(Mutex::new(fixed_now())));
    let mut deps = common::api_state_deps(
        common::lazy_store(),
        false,
        Arc::new(AtomicBool::new(true)),
        Arc::new(AtomicBool::new(false)),
    );
    deps.clock = Arc::clone(&clock) as Arc<dyn Clock>;
    (ApiState::new(deps), clock)
}

fn request(method: &str, uri: &str, peer: &str) -> axum::http::request::Builder {
    Request::builder()
        .method(method)
        .uri(uri)
        .extension(ConnectInfo(SocketAddr::new(peer.parse().unwrap(), 40_000)))
}

async fn send(router: &Router, req: Request<Body>) -> (StatusCode, HeaderMap, Value) {
    let res = router.clone().oneshot(req).await.unwrap();
    let (parts, body) = res.into_parts();
    let bytes = to_bytes(body, 64 * 1024).await.unwrap();
    let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (parts.status, parts.headers, body)
}

async fn new_code(router: &Router, peer: &str) -> (StatusCode, HeaderMap, Value) {
    let req = request("POST", "/auth/device/code", peer);
    send(router, req.body(Body::empty()).unwrap()).await
}

async fn poll(router: &Router, device_code: &Value) -> (StatusCode, HeaderMap, Value) {
    let req = request("POST", "/auth/device/token", "203.0.113.1")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({ "device_code": device_code }).to_string(),
        ))
        .unwrap();
    send(router, req).await
}

async fn me(router: &Router, token: &str) -> StatusCode {
    let req = request("GET", "/v1/me", "203.0.113.1")
        .header(header::AUTHORIZATION, format!("Bearer {token}"));
    send(router, req.body(Body::empty()).unwrap()).await.0
}

async fn alice_id(state: &ApiState) -> uuid::Uuid {
    common::seeded_auth_for(state, "111", "alice").await.user_id
}

#[tokio::test]
async fn device_flow_runs_on_the_standalone_router() {
    let (state, clock) = state();
    let router = common::build_router(state.clone());

    let (status, headers, code) = new_code(&router, "203.0.113.1").await;
    assert_eq!(status, StatusCode::OK, "{code}");
    assert_eq!(headers[header::CACHE_CONTROL], "no-store");
    assert_eq!(code["verification_uri"], "/auth/device");
    assert_eq!(code["interval"], 5);

    let (status, _, body) = poll(&router, &code["device_code"]).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body, json!({ "error": "authorization_pending" }));
    // Polling the same code again at once is throttled per code.
    let (status, _, body) = poll(&router, &code["device_code"]).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body, json!({ "error": "slow_down", "interval": 10 }));

    state
        .auth_service()
        .authorize_device_code(
            alice_id(&state).await,
            "github-user-111",
            code["user_code"].as_str().unwrap(),
            fixed_now() + chrono::Duration::hours(12),
        )
        .await
        .unwrap();
    clock.advance_secs(10);
    let (status, headers, body) = poll(&router, &code["device_code"]).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(headers[header::CACHE_CONTROL], "no-store");
    assert_eq!(body["token_type"], "Bearer");
    // The approving session signed in at `fixed_now` with 12h left; the
    // CLI session is capped at its expiry, so 10 elapsed seconds are not
    // re-granted (#527).
    assert_eq!(body["expires_in"], 43_190);
    let token = body["access_token"].as_str().unwrap();
    assert_eq!(me(&router, token).await, StatusCode::OK);

    let (status, _, body) = poll(&router, &code["device_code"]).await;
    assert_eq!(status, StatusCode::GONE);
    assert_eq!(body, json!({ "error": "consumed" }));
}

#[tokio::test]
async fn device_code_approval_is_scoped_to_the_approvers_tenants() {
    let (state, _) = state();
    let router = common::build_router(state.clone());
    let (_, _, code) = new_code(&router, "203.0.113.1").await;
    let err = state
        .auth_service()
        .authorize_device_code(
            alice_id(&state).await,
            "github-user-222",
            code["user_code"].as_str().unwrap(),
            fixed_now() + chrono::Duration::hours(12),
        )
        .await
        .unwrap_err();
    assert_eq!(err.to_string(), "tenant not found");
    let (_, _, body) = poll(&router, &code["device_code"]).await;
    assert_eq!(body["error"], "authorization_pending");
}

#[tokio::test]
async fn device_token_rejections_keep_the_rfc8628_shape() {
    let (state, clock) = state();
    let router = common::build_router(state);
    let (_, _, code) = new_code(&router, "203.0.113.1").await;
    clock.advance_secs(601);
    let (status, _, body) = poll(&router, &code["device_code"]).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "expired_token");
    let (_, _, body) = poll(&router, &json!("unknown")).await;
    assert_eq!(body["error"], "invalid_grant");

    let json_type = "application/json";
    for (content_type, payload, expected) in [
        (json_type, "{".to_owned(), 400),
        (json_type, "{}".to_owned(), 400),
        (
            json_type,
            json!({ "device_code": "a".repeat(129) }).to_string(),
            400,
        ),
        ("text/plain", "{}".to_owned(), 415),
        (json_type, "a".repeat(256 * 1024 + 1), 413),
    ] {
        let req = request("POST", "/auth/device/token", "203.0.113.1")
            .header(header::CONTENT_TYPE, content_type)
            .body(Body::from(payload))
            .unwrap();
        let (status, _, body) = send(&router, req).await;
        assert_eq!(status.as_u16(), expected);
        assert_eq!(body, json!({ "error": "invalid_request" }), "{expected}");
    }
}

#[tokio::test]
async fn polling_is_never_limited_per_address() {
    let (state, _) = state();
    let router = common::build_router(state.clone());
    for _ in 0..100 {
        let code = state.auth_service().create_device_code().await.unwrap();
        let (status, _, body) = poll(&router, &json!(code.device_code.expose_secret())).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"], "authorization_pending");
    }
}

#[tokio::test]
async fn code_issuance_is_limited_per_client_address() {
    let (state, _) = state();
    let router = common::build_router(state);
    for _ in 0..5 {
        assert_eq!(new_code(&router, "203.0.113.1").await.0, StatusCode::OK);
    }
    let (status, headers, body) = new_code(&router, "203.0.113.1").await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(body["error"], "slow_down");
    assert_eq!(headers[header::RETRY_AFTER], "60");
    assert_eq!(new_code(&router, "203.0.113.2").await.0, StatusCode::OK);
    // An untrusted peer cannot pick its own bucket.
    let req = request("POST", "/auth/device/code", "203.0.113.1")
        .header("x-forwarded-for", "198.51.100.7")
        .body(Body::empty())
        .unwrap();
    assert_eq!(send(&router, req).await.0, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn code_issuance_keys_by_the_client_behind_a_trusted_proxy() {
    let (mut state, _) = state();
    state.config.trusted_proxy_cidrs = vec![IpCidr::parse("10.0.0.0/8").unwrap()];
    let router = common::build_router(state);
    let via_proxy = |client: &str| {
        request("POST", "/auth/device/code", "10.0.0.1")
            .header("x-forwarded-for", client)
            .body(Body::empty())
            .unwrap()
    };
    for _ in 0..5 {
        assert_eq!(
            send(&router, via_proxy("203.0.113.1")).await.0,
            StatusCode::OK
        );
    }
    assert_eq!(
        send(&router, via_proxy("203.0.113.1")).await.0,
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_eq!(
        send(&router, via_proxy("203.0.113.2")).await.0,
        StatusCode::OK
    );
}

#[tokio::test]
async fn device_routes_reject_cross_origin_browsers() {
    let (state, _) = state();
    let router = common::build_router(state);
    for uri in ["/auth/device/code", "/auth/device/token"] {
        let req = request("POST", uri, "203.0.113.1")
            .header(header::HOST, "factory.internal")
            .header(header::ORIGIN, "http://evil.example")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(r#"{"device_code":"x"}"#))
            .unwrap();
        let (status, _, body) = send(&router, req).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{uri}");
        assert_eq!(body["error"], "invalid_request");
    }
}

#[tokio::test]
async fn cross_origin_code_requests_do_not_spend_address_budget() {
    let (state, _) = state();
    let router = common::build_router(state);
    let peer = "203.0.113.9";

    // Exceed the 5/min bucket with cross-origin POSTs: each is refused with
    // 403 and must leave the victim IP's budget untouched.
    for _ in 0..8 {
        let req = request("POST", "/auth/device/code", peer)
            .header(header::HOST, "factory.internal")
            .header(header::ORIGIN, "https://evil.example")
            .body(Body::empty())
            .unwrap();
        let (status, headers, body) = send(&router, req).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body["error"], "invalid_request");
        assert_eq!(headers[header::CACHE_CONTROL], "no-store");
        assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
    }

    // All 5 legitimate requests from the same IP still succeed.
    for i in 0..5 {
        let req = request("POST", "/auth/device/code", peer)
            .header(header::HOST, "factory.internal")
            .header(header::ORIGIN, "http://factory.internal")
            .body(Body::empty())
            .unwrap();
        let (status, _, body) = send(&router, req).await;
        assert_eq!(status, StatusCode::OK, "legitimate request {i}: {body}");
    }

    // The 6th legitimate request still hits 429 with security headers.
    let req = request("POST", "/auth/device/code", peer)
        .header(header::HOST, "factory.internal")
        .header(header::ORIGIN, "http://factory.internal")
        .body(Body::empty())
        .unwrap();
    let (status, headers, body) = send(&router, req).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(body["error"], "slow_down");
    assert_eq!(headers[header::RETRY_AFTER], "60");
    assert_eq!(headers[header::CACHE_CONTROL], "no-store");
    assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
}

fn bearer_post(uri: &str, token: Option<&str>, body: &Value) -> Request<Body> {
    let mut req =
        request("POST", uri, "203.0.113.1").header(header::CONTENT_TYPE, "application/json");
    if let Some(token) = token {
        req = req.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    req.body(Body::from(body.to_string())).unwrap()
}

#[tokio::test]
async fn session_routes_require_a_live_cli_bearer_token() {
    let (state, _) = state();
    let now = fixed_now();
    let alice = common::seeded_auth_for(&state, "111", "alice").await;
    let session = state
        .auth_service()
        .create_session(alice.user_id, alice.tenant_id, SessionKind::Browser)
        .await
        .unwrap();
    let browser = session.token.expose_secret().to_owned();
    let router = common::build_router(state.clone());
    let body = json!({ "slug": "github-user-111" });
    for uri in ["/v1/auth/logout", "/v1/auth/tenant/switch"] {
        for token in [None, Some("nope"), Some(browser.as_str())] {
            let (status, headers, problem) = send(&router, bearer_post(uri, token, &body)).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{uri}");
            assert_eq!(headers[header::CONTENT_TYPE], "application/problem+json");
            assert_eq!(problem["status"], 401);
        }
        // The session cookie is never a credential on `/v1/*`.
        let mut req = bearer_post(uri, None, &body);
        req.headers_mut().insert(
            header::COOKIE,
            format!("factory_session={browser}").parse().unwrap(),
        );
        assert_eq!(send(&router, req).await.0, StatusCode::UNAUTHORIZED);
    }
    // The refused requests revoked nothing.
    let record = state
        .browser_login()
        .identity_store
        .resolve_session(&hash_session_token(&browser), now)
        .await
        .unwrap();
    assert!(record.is_some());
}

#[tokio::test]
async fn tenant_list_returns_only_the_callers_tenants() {
    let (state, _) = state();
    // Bob also belongs to a group tenant that Alice does not.
    state
        .browser_login()
        .identity_store
        .sync_login(
            "github",
            &ExternalIdentity {
                subject: "222".to_owned(),
                login: "bob".to_owned(),
                email: None,
            },
            &[GroupSync {
                external_group_id: "999".to_owned(),
                name: "acme".to_owned(),
                role: TenantRole::Member,
            }],
            fixed_now(),
        )
        .await
        .unwrap();
    let router = common::build_router(state);
    let list = |token: Option<&str>| {
        let mut req = request("GET", "/v1/auth/tenants", "203.0.113.1");
        if let Some(token) = token {
            req = req.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        send(&router, req.body(Body::empty()).unwrap())
    };

    let (status, _, body) = list(Some(ALICE_TOKEN)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let alice_slugs: Vec<&str> = body["tenants"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["slug"].as_str().unwrap())
        .collect();
    assert_eq!(alice_slugs, ["github-user-111"]);

    let (status, _, body) = list(Some(BOB_TOKEN)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let bob_slugs: Vec<&str> = body["tenants"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["slug"].as_str().unwrap())
        .collect();
    assert!(bob_slugs.contains(&"github-org-999"), "{bob_slugs:?}");
    assert!(bob_slugs.contains(&"github-user-222"), "{bob_slugs:?}");

    assert_eq!(list(None).await.0, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn logout_revokes_only_the_presented_session() {
    let (state, _) = state();
    let router = common::build_router(state);
    let logout = || bearer_post("/v1/auth/logout", Some(ALICE_TOKEN), &json!({}));
    assert_eq!(send(&router, logout()).await.0, StatusCode::NO_CONTENT);
    assert_eq!(me(&router, ALICE_TOKEN).await, StatusCode::UNAUTHORIZED);
    assert_eq!(send(&router, logout()).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(me(&router, BOB_TOKEN).await, StatusCode::OK);
}

#[tokio::test]
async fn tenant_switch_rotates_within_the_callers_tenants_only() {
    let (state, clock) = state();
    // Bob also belongs to a group tenant that Alice does not.
    state
        .browser_login()
        .identity_store
        .sync_login(
            "github",
            &ExternalIdentity {
                subject: "222".to_owned(),
                login: "bob".to_owned(),
                email: None,
            },
            &[GroupSync {
                external_group_id: "999".to_owned(),
                name: "acme".to_owned(),
                role: TenantRole::Member,
            }],
            fixed_now(),
        )
        .await
        .unwrap();
    let bob = common::seeded_auth_for(&state, "222", "bob").await;
    let bobs = state
        .browser_login()
        .identity_store
        .list_user_tenants(bob.user_id)
        .await
        .unwrap();
    let router = common::build_router(state.clone());
    let switch = |token: &str, slug: &str| {
        bearer_post(
            "/v1/auth/tenant/switch",
            Some(token),
            &json!({ "slug": slug }),
        )
    };

    for tenant in &bobs {
        for reference in [tenant.slug.clone(), tenant.tenant_id.to_string()] {
            let (status, _, problem) = send(&router, switch(ALICE_TOKEN, &reference)).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{reference}");
            assert_eq!(problem["detail"], "tenant not found");
        }
    }
    let (status, _, _) = send(&router, switch(ALICE_TOKEN, "")).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(me(&router, ALICE_TOKEN).await, StatusCode::OK);

    // One hour before expiry, the rotated session has one hour left (#188).
    let expires_at = fixed_now() + chrono::Duration::days(30);
    clock.advance_secs(30 * 24 * 3600 - 3600);
    let other = bobs.iter().find(|t| t.tenant_id != bob.tenant_id).unwrap();
    let (status, headers, body) = send(&router, switch(BOB_TOKEN, &other.slug)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(headers[header::CACHE_CONTROL], "no-store");
    assert_eq!(body["tenant_slug"], other.slug);
    assert_eq!(body["expires_in"], 3600);
    let token = body["access_token"].as_str().unwrap();
    let rotated = state
        .browser_login()
        .identity_store
        .resolve_session(&hash_session_token(token), clock.now())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rotated.tenant_id, other.tenant_id);
    assert_eq!(rotated.expires_at, expires_at);
    assert_eq!(me(&router, BOB_TOKEN).await, StatusCode::UNAUTHORIZED);
}

/// #526: approving a code and then losing the membership before the next
/// poll is a permanent refusal (`400 access_denied`), never a `500`.
#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn device_poll_after_membership_loss_is_access_denied(pool: sqlx::PgPool) {
    let store = common::pg_store(pool.clone());
    let state = common::api_state_pg(store.clone(), false).await;
    let router = common::build_router(state.clone());
    let (status, _, code) = new_code(&router, "203.0.113.1").await;
    assert_eq!(status, StatusCode::OK, "{code}");
    let alice = alice_id(&state).await;
    state
        .auth_service()
        .authorize_device_code(
            alice,
            "github-user-111",
            code["user_code"].as_str().unwrap(),
            fixed_now() + chrono::Duration::hours(12),
        )
        .await
        .unwrap();
    sqlx::query(
        "DELETE FROM tenant_memberships \
         WHERE user_id = $1 AND tenant_id IN (SELECT id FROM tenants WHERE slug = 'github-user-111')",
    )
    .bind(alice)
    .execute(&pool)
    .await
    .unwrap();
    let (status, _, body) = poll(&router, &code["device_code"]).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body, json!({ "error": "access_denied" }));
}

/// #527: a CLI session minted from a device approval never outlives the
/// approving browser session, and `expires_in` reports the capped lifetime.
#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn device_session_is_capped_at_approver_session_expiry(pool: sqlx::PgPool) {
    let store = common::pg_store(pool.clone());
    let state = common::api_state_pg(store.clone(), false).await;
    let router = common::build_router(state.clone());
    let (status, _, code) = new_code(&router, "203.0.113.1").await;
    assert_eq!(status, StatusCode::OK, "{code}");
    state
        .auth_service()
        .authorize_device_code(
            alice_id(&state).await,
            "github-user-111",
            code["user_code"].as_str().unwrap(),
            fixed_now() + chrono::Duration::minutes(5),
        )
        .await
        .unwrap();
    let (status, _, body) = poll(&router, &code["device_code"]).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["expires_in"], 300);
    let token = body["access_token"].as_str().unwrap();
    let resolved = state
        .browser_login()
        .identity_store
        .resolve_session(&hash_session_token(token), fixed_now())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        resolved.expires_at,
        fixed_now() + chrono::Duration::minutes(5)
    );
}
