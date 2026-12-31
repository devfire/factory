mod limits;
mod tenant_switch;
mod workflow_validate;

use crate::UiRoute;
use std::sync::{Arc, Mutex};

use super::*;
use crate::middleware::{
    CSP_HEADER, STRICT_UI_CSP, X_CONTENT_TYPE_OPTIONS, loopback_csp, metric_method,
    security_headers_middleware,
};
use async_trait::async_trait;
use axum::extract::Request;
use axum::middleware as axum_mw;
use axum::routing::post;
use chrono::{DateTime, TimeZone, Utc};
use factory_api::auth::{LoginAllowlist, hash_session_token};
use factory_core::identity::{
    AuthenticatedIdentity, IdentityError, IdentityProvider, IdentityStore, ProviderKind,
    SessionKind,
};
use factory_core::identity_memory::InMemoryIdentityStore;
use factory_core::ports::Clock;
use tower::ServiceExt;
use url::Url;

const BROWSER_TOKEN: &str = "browser-session-token-12345678";

struct FakeProvider;

#[async_trait]
impl IdentityProvider for FakeProvider {
    fn kind(&self) -> ProviderKind {
        ProviderKind::Github
    }
    fn authorize_url(&self, _state: &str, _challenge: &str) -> Url {
        Url::parse("https://github.com/login/oauth/authorize").unwrap()
    }
    async fn authenticate(
        &self,
        _code: &str,
        _verifier: &str,
    ) -> Result<AuthenticatedIdentity, IdentityError> {
        Err(IdentityError::ExchangeFailed)
    }
}

fn seed_browser(store: &InMemoryIdentityStore) {
    let now = Utc.with_ymd_and_hms(2026, 12, 17, 12, 0, 0).unwrap();
    let _alice_id = store.seed_session(
        "111",
        "alice",
        BROWSER_TOKEN,
        SessionKind::Browser,
        now + chrono::Duration::seconds(43_200),
        now,
    );
}

fn test_store() -> Arc<InMemoryIdentityStore> {
    let store = Arc::new(InMemoryIdentityStore::new());
    seed_browser(&store);
    store
}

fn browser_cookie() -> String {
    format!("factory_session={BROWSER_TOKEN}")
}

fn session_csrf() -> String {
    auth::csrf_token_for(hash_session_token(BROWSER_TOKEN).as_str())
}

struct FakeClock(Mutex<DateTime<Utc>>);

impl FakeClock {
    fn new() -> Self {
        Self(Mutex::new(
            Utc.with_ymd_and_hms(2026, 12, 17, 12, 0, 0).unwrap(),
        ))
    }

    fn advance_secs(&self, secs: i64) {
        let mut guard = self.0.lock().unwrap();
        *guard += chrono::Duration::seconds(secs);
    }
}

impl Clock for FakeClock {
    fn now(&self) -> DateTime<Utc> {
        *self.0.lock().unwrap()
    }
}

#[test]
fn markdown_sanitizer_strips_xss_and_javascript_urls() {
    let md = "# Plan\n\n<script>alert(1)</script>\n\n[click](javascript:alert(2))\n\n<img src=x onerror=alert(3)>";
    let html = ui::SanitizedHtml::from_markdown(md);
    assert!(html.as_str().contains("<h1>Plan</h1>"));
    assert!(!html.as_str().contains("<script"));
    assert!(!html.as_str().contains("javascript:"));
    assert!(!html.as_str().contains("onerror"));
}

fn test_auth_state(store: Arc<InMemoryIdentityStore>, clock: Arc<dyn Clock>) -> auth::AuthState {
    auth::AuthState {
        identity_store: store,
        identity_provider: Some(Arc::new(FakeProvider)),
        allowlist: Arc::new(LoginAllowlist::parse(None, None, true).unwrap()),
        clock,
        local_login_enabled: true,
        trusted_proxy_cidrs: Arc::new(Vec::new()),
        public_base_url: None,
    }
}

fn test_app_with(store: Arc<InMemoryIdentityStore>, clock: Arc<dyn Clock>) -> Router {
    let auth_state = test_auth_state(store, clock);
    let policy = auth_state.origin_policy();
    let login_routes = Router::new()
        .ui_route("/ui/login", get(auth::login_page))
        .ui_route("/ui/login/local", post(auth::local_login))
        .ui_route("/ui/logout", post(auth::logout))
        .with_state(auth_state.clone())
        .route_layer(axum_mw::from_fn_with_state(
            policy.clone(),
            security_headers_middleware,
        ));
    Router::new()
        .ui_route("/ui", get(|| async { "ok" }))
        .ui_route("/ui/dashboard.js", get(|| async { "//js" }))
        .route_layer(axum_mw::from_fn_with_state(
            auth_state,
            auth::require_ui_auth,
        ))
        .route_layer(axum_mw::from_fn_with_state(
            policy,
            security_headers_middleware,
        ))
        .merge(login_routes)
}

fn test_app() -> Router {
    test_app_with(test_store(), Arc::new(FakeClock::new()))
}

#[tokio::test]
async fn local_login_accepts_provisioned_user_and_rejects_wrong_password() {
    let store = Arc::new(InMemoryIdentityStore::new());
    let now = Utc.with_ymd_and_hms(2026, 12, 17, 12, 0, 0).unwrap();
    let hash = factory_core::local_auth::hash_password("correct horse battery").unwrap();
    store.upsert_local_user("admin", &hash, now).await.unwrap();
    assert!(store.has_local_user().await.unwrap());
    let app = test_app_with(store, Arc::new(FakeClock::new()));

    let csrf = auth::csrf_token_for("seed");
    let login = |password: &str| {
        Request::builder()
            .method("POST")
            .uri("/ui/login/local")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(header::COOKIE, "factory_login_csrf=seed")
            .body(axum::body::Body::from(format!(
                "username=Admin&password={password}&next=%2Fui&csrf_token={csrf}"
            )))
            .unwrap()
    };

    // Login CSRF: correct credentials are refused without the cookie the
    // token is bound to, and from an opaque origin even with it.
    let mut no_cookie = login("correct%20horse%20battery");
    no_cookie.headers_mut().remove(header::COOKIE);
    let mut opaque = login("correct%20horse%20battery");
    opaque
        .headers_mut()
        .insert(header::ORIGIN, "null".parse().unwrap());
    for forged in [no_cookie, opaque] {
        let res = app.clone().oneshot(forged).await.unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);
        assert!(res.headers().get(header::SET_COOKIE).is_none());
    }

    // Wrong password: 401 login page, no session cookie.
    let res = app
        .clone()
        .oneshot(login("wrong%20password"))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    assert!(res.headers().get(header::SET_COOKIE).is_none());

    // Unknown user gets the identical response (no enumeration).
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/ui/login/local")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(header::COOKIE, "factory_login_csrf=seed")
                .body(axum::body::Body::from(format!(
                    "username=nobody&password=whatever123&csrf_token={csrf}"
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

    // Correct password (username case-insensitive): redirect + cookie,
    // and the cookie authenticates /ui.
    let res = app
        .clone()
        .oneshot(login("correct%20horse%20battery"))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    let cookie = res
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    assert!(cookie.starts_with("factory_session="));
    let res = app
        .oneshot(
            Request::builder()
                .uri("/ui")
                .header(header::COOKIE, cookie)
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
}

#[tokio::test]
async fn login_page_hidden_next_roundtrips_to_device_page() {
    // Regression (#300): the hidden form field must carry the raw `next`.
    // Browsers percent-encode form submissions, so an encoded value
    // double-encodes and `safe_next` rejects it, landing local sign-in on
    // `/ui` instead of the device-approval page. Only the GitHub link
    // takes the encoded form.
    let app = test_app();
    let res = app
        .oneshot(
            Request::builder()
                .uri("/ui/login?next=%2Fauth%2Fdevice%3Fuser_code%3DABCD2345")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let body = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    let body = String::from_utf8(body.to_vec()).unwrap();
    assert!(
        body.contains(r#"name="next" value="/auth/device?user_code=ABCD2345""#),
        "hidden next must be raw, got: {body:.500}"
    );
    assert!(
        body.contains("/auth/github?next=%2Fauth%2Fdevice%3Fuser_code%3DABCD2345"),
        "GitHub link next must be encoded, got: {body:.500}"
    );
}

#[tokio::test]
async fn ui_auth_and_security_headers_enforced() {
    let app = test_app();

    // No WWW-Authenticate challenge: the browser must never show its
    // native prompt. Page loads get the in-page login screen instead.
    let unauth = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/ui")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);
    assert!(!unauth.headers().contains_key(header::WWW_AUTHENTICATE));
    // Only the sign-in form's CSRF cookie is planted, never a session.
    let planted: Vec<_> = unauth
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .collect();
    assert!(
        matches!(planted.as_slice(), [c] if c.as_bytes().starts_with(b"factory_login_csrf=")),
        "unexpected cookies: {planted:?}"
    );
    // The 401 login page carries the security headers (they wrap auth).
    assert_eq!(unauth.headers().get(&CSP_HEADER).unwrap(), STRICT_UI_CSP);
    assert_eq!(
        unauth.headers().get(header::CACHE_CONTROL).unwrap(),
        "no-store"
    );
    let body = axum::body::to_bytes(unauth.into_body(), usize::MAX)
        .await
        .unwrap();
    let body = String::from_utf8(body.to_vec()).unwrap();
    assert!(
        body.contains("login-card"),
        "expected login page, got: {body:.200}"
    );
    assert!(
        body.contains("/auth/github?next="),
        "expected GitHub sign-in link, got: {body:.200}"
    );

    // Script assets get a bare 401, never the login page.
    let js = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/ui/dashboard.js")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(js.status(), StatusCode::UNAUTHORIZED);
    let js_body = axum::body::to_bytes(js.into_body(), usize::MAX)
        .await
        .unwrap();
    let problem: serde_json::Value = serde_json::from_slice(&js_body).unwrap();
    assert_eq!(problem["type"], "urn:factory:error:unauthorized");

    // Non-page requests get a bare 401, still with no challenge header.
    let unauth_post = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/ui")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauth_post.status(), StatusCode::UNAUTHORIZED);
    assert!(!unauth_post.headers().contains_key(header::WWW_AUTHENTICATE));

    // Bearer/Basic headers no longer authenticate the UI (cookie only).
    let basic = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/ui")
                .header(header::AUTHORIZATION, "Basic invalid")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(basic.status(), StatusCode::UNAUTHORIZED);
    let ok = app
        .oneshot(
            Request::builder()
                .uri("/ui")
                .header(header::COOKIE, browser_cookie())
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok.status(), StatusCode::OK);
    assert_eq!(ok.headers().get(&CSP_HEADER).unwrap(), STRICT_UI_CSP);
    assert_eq!(
        ok.headers().get(&X_CONTENT_TYPE_OPTIONS).unwrap(),
        "nosniff"
    );
}

#[tokio::test]
async fn loopback_hosts_get_loopback_csp_public_hosts_stay_strict() {
    let app = test_app();
    let loopback_8888 = loopback_csp(Some("8888"));
    for (host, expected) in [
        ("127.0.0.1:8888", loopback_8888.as_str()),
        ("localhost:8888", loopback_8888.as_str()),
        ("[::1]:8888", loopback_8888.as_str()),
        ("factory.example.com", STRICT_UI_CSP),
        ("factory.example.com:8443", STRICT_UI_CSP),
    ] {
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/ui")
                    .header(header::HOST, host)
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            res.headers().get(&CSP_HEADER).unwrap(),
            expected,
            "host {host}"
        );
    }
    // The loopback policy must actually cover the reported failure: a
    // form-action destination on a sibling loopback alias, with the
    // exact port (no `:*` wildcard some engines ignore) plus scheme
    // sources for engines that mishandle IP-literal host sources.
    assert!(
        loopback_8888.contains("form-action 'self' http://127.0.0.1:8888 http://localhost:8888")
    );
    assert!(loopback_8888.contains("http: https:; frame-ancestors"));
    assert!(!loopback_8888.contains(":*"));
    // No explicit port in the authority: sources carry no port suffix.
    assert!(loopback_csp(None).contains("form-action 'self' http://127.0.0.1 http://localhost"));
    // script/connect stay host-exact: no bare scheme sources there.
    assert!(!loopback_8888.contains("script-src 'self' http: https:"));
    assert!(!loopback_8888.contains("connect-src 'self' http: https:"));
}

#[tokio::test]
async fn browser_cookie_authenticates_and_logout_requires_csrf() {
    let app = test_app();
    let cookie = browser_cookie();

    let authed = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/ui")
                .header(header::COOKIE, &cookie)
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(authed.status(), StatusCode::OK);

    let wrong = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/ui")
                .header(header::COOKIE, "factory_session=wrong-token")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(wrong.status(), StatusCode::UNAUTHORIZED);

    let no_token = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/ui/logout")
                .header(header::COOKIE, &cookie)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(axum::body::Body::from("csrf_token=forged"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(no_token.status(), StatusCode::FORBIDDEN);

    let out = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/ui/logout")
                .header(header::COOKIE, &cookie)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(axum::body::Body::from(format!(
                    "csrf_token={}",
                    session_csrf()
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(out.status(), StatusCode::SEE_OTHER);
    assert!(
        out.headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("Max-Age=0")
    );

    let again = app
        .oneshot(
            Request::builder()
                .uri("/ui")
                .header(header::COOKIE, &cookie)
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(again.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn session_survives_across_pods_and_rejects_revocation_or_expiry() {
    let store = test_store();
    let clock = Arc::new(FakeClock::new());
    let pod_a = test_app_with(store.clone(), Arc::clone(&clock) as Arc<dyn Clock>);
    let pod_b = test_app_with(store.clone(), Arc::clone(&clock) as Arc<dyn Clock>);
    let cookie = browser_cookie();

    // Pod B (different router) accepts the session minted for Pod A:
    // sessions are resolved from the shared store by token hash.
    let ok = pod_b
        .clone()
        .oneshot(
            Request::builder()
                .uri("/ui")
                .header(header::COOKIE, &cookie)
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok.status(), StatusCode::OK);

    // Revocation immediately kills the session everywhere.
    store
        .revoke_session(&hash_session_token(BROWSER_TOKEN), clock.now())
        .await
        .unwrap();
    let revoked = pod_a
        .oneshot(
            Request::builder()
                .uri("/ui")
                .header(header::COOKIE, &cookie)
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(revoked.status(), StatusCode::UNAUTHORIZED);

    // A fresh store+clock: advancing past the 12h expiry also rejects.
    let store2 = test_store();
    let clock2 = Arc::new(FakeClock::new());
    let pod_c = test_app_with(store2, Arc::clone(&clock2) as Arc<dyn Clock>);
    clock2.advance_secs(43_200);
    let expired = pod_c
        .oneshot(
            Request::builder()
                .uri("/ui")
                .header(header::COOKIE, &cookie)
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(expired.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn session_store_error_is_503_not_signed_out() {
    let store = test_store();
    store.fail_next_resolve_sessions(1);
    let app = test_app_with(store, Arc::new(FakeClock::new()));
    let res = app
        .oneshot(
            Request::builder()
                .uri("/ui")
                .header(header::COOKIE, browser_cookie())
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    let problem: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(problem["type"], "urn:factory:error:service-unavailable");
}

#[tokio::test]
async fn failed_logout_revoke_is_503_not_success() {
    let store = test_store();
    store.fail_next_revoke_sessions(1);
    let app = test_app_with(store, Arc::new(FakeClock::new()));
    let res = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/ui/logout")
                .header(header::COOKIE, browser_cookie())
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(axum::body::Body::from(format!(
                    "csrf_token={}",
                    session_csrf()
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(
        res.headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("Max-Age=0"),
        "session cookie must still be cleared"
    );
    let body = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    let body = String::from_utf8(body.to_vec()).unwrap();
    assert!(
        body.contains("may still be active"),
        "expected unconfirmed sign-out message, got: {body:.200}"
    );
}

#[test]
fn ui_route_accepts_only_browser_paths() {
    for path in ["/ui", "/ui/anything", "/", "/auth/device"] {
        let _router = Router::<()>::new().ui_route(path, get(|| async {}));
    }
    for path in [
        "/v1/shadow",
        "/uix",
        "/auth/device/code",
        "/auth/device/token",
        "/auth/local/token",
        "/healthz",
    ] {
        let built = std::panic::catch_unwind(|| {
            let _router = Router::<()>::new().ui_route(path, get(|| async {}));
        });
        assert!(built.is_err(), "{path} was accepted");
    }
}
