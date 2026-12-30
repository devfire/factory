use super::*;
use crate::UiRoute;
use factory_core::identity::{ExternalIdentity, GroupSync, NewSession, TenantRole};

struct Fixture {
    store: Arc<InMemoryIdentityStore>,
    clock: Arc<FakeClock>,
    app: Router,
    personal_tenant_id: uuid::Uuid,
    org_tenant_id: uuid::Uuid,
    original_expiry: DateTime<Utc>,
    cli_token: &'static str,
}

async fn setup_fixture(public_base_url: Option<&str>) -> Fixture {
    let store = Arc::new(InMemoryIdentityStore::new());
    let clock = Arc::new(FakeClock::new());
    let start = clock.now();
    let alice = store
        .sync_login(
            "github",
            &ExternalIdentity {
                subject: "111".to_owned(),
                login: "alice".to_owned(),
                email: None,
            },
            &[GroupSync {
                external_group_id: "acme".to_owned(),
                name: "Acme Org".to_owned(),
                role: TenantRole::Admin,
            }],
            start,
        )
        .await
        .unwrap();
    store
        .sync_login(
            "github",
            &ExternalIdentity {
                subject: "222".to_owned(),
                login: "bob".to_owned(),
                email: None,
            },
            &[],
            start,
        )
        .await
        .unwrap();
    let org_tenant_id = alice
        .memberships
        .iter()
        .find(|m| m.slug == "github-org-acme")
        .unwrap()
        .tenant_id;
    let original_expiry = start + chrono::Duration::seconds(43_200);
    let cli_token = "cli-session-token-1234567890";
    for (token, kind) in [
        (BROWSER_TOKEN, SessionKind::Browser),
        (cli_token, SessionKind::Cli),
    ] {
        store
            .create_session(&NewSession {
                token_sha256: hash_session_token(token),
                user_id: alice.user_id,
                tenant_id: alice.personal_tenant_id,
                kind,
                expires_at: original_expiry,
                created_at: start,
            })
            .await
            .unwrap();
    }
    let mut auth_state = test_auth_state(store.clone(), Arc::clone(&clock) as Arc<dyn Clock>);
    auth_state.public_base_url = public_base_url.map(|u| Url::parse(u).unwrap());
    let policy = auth_state.origin_policy();
    let app = Router::new()
        .ui_route("/ui", get(|| async { "ok" }))
        .ui_route("/ui/csrf", get(auth::csrf_endpoint))
        .ui_route("/ui/tenant/switch", post(auth::tenant_switch))
        .with_state(auth_state.clone())
        .route_layer(axum_mw::from_fn_with_state(
            auth_state,
            auth::require_ui_auth,
        ))
        .route_layer(axum_mw::from_fn_with_state(
            policy,
            security_headers_middleware,
        ));
    Fixture {
        store,
        clock,
        app,
        personal_tenant_id: alice.personal_tenant_id,
        org_tenant_id,
        original_expiry,
        cli_token,
    }
}

fn json_switch(
    host: Option<&str>,
    cookie: Option<&str>,
    csrf: Option<&str>,
    body: &str,
) -> Request<axum::body::Body> {
    let mut b = Request::builder()
        .method("POST")
        .uri("/ui/tenant/switch")
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(host) = host {
        b = b.header(header::HOST, host);
    }
    if let Some(cookie) = cookie {
        b = b.header(header::COOKIE, cookie);
    }
    if let Some(csrf) = csrf {
        b = b.header("x-csrf-token", csrf);
    }
    b.body(axum::body::Body::from(body.to_owned())).unwrap()
}

fn form_switch(host: Option<&str>, token: &str, body: String) -> Request<axum::body::Body> {
    let mut b = Request::builder()
        .method("POST")
        .uri("/ui/tenant/switch")
        .header(header::COOKIE, format!("factory_session={token}"))
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
    if let Some(host) = host {
        b = b.header(header::HOST, host);
    }
    b.body(axum::body::Body::from(body)).unwrap()
}

fn extract_session_token(set_cookie: &str) -> String {
    set_cookie
        .split(';')
        .next()
        .unwrap()
        .strip_prefix("factory_session=")
        .unwrap()
        .to_owned()
}

#[tokio::test]
async fn browser_tenant_switch_enforces_auth_csrf_bounds_and_membership() {
    let fx = setup_fixture(None).await;
    let cookie = browser_cookie();
    let csrf = session_csrf();

    // Unauthenticated and CLI Bearer requests get 401.
    let unauth = json_switch(None, None, None, r#"{"slug":"github-org-acme"}"#);
    let bearer = Request::builder()
        .method("POST")
        .uri("/ui/tenant/switch")
        .header(header::AUTHORIZATION, format!("Bearer {}", fx.cli_token))
        .header(header::CONTENT_TYPE, "application/json")
        .body(axum::body::Body::from(r#"{"slug":"github-org-acme"}"#))
        .unwrap();
    for req in [unauth, bearer] {
        assert_eq!(
            fx.app.clone().oneshot(req).await.unwrap().status(),
            StatusCode::UNAUTHORIZED
        );
    }

    // Missing/bad CSRF on JSON and form requests gets 403 without setting a cookie.
    for req in [
        json_switch(None, Some(&cookie), None, r#"{"slug":"github-org-acme"}"#),
        json_switch(
            None,
            Some(&cookie),
            Some("forged"),
            r#"{"slug":"github-org-acme"}"#,
        ),
        form_switch(
            None,
            BROWSER_TOKEN,
            "slug=github-org-acme&csrf_token=forged".to_owned(),
        ),
    ] {
        let res = fx.app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);
        assert!(res.headers().get(header::SET_COOKIE).is_none());
    }

    // Unsupported Content-Type gets 415.
    let plain = Request::builder()
        .method("POST")
        .uri("/ui/tenant/switch")
        .header(header::COOKIE, &cookie)
        .header(header::CONTENT_TYPE, "text/plain")
        .body(axum::body::Body::from("github-org-acme"))
        .unwrap();
    assert_eq!(
        fx.app.clone().oneshot(plain).await.unwrap().status(),
        StatusCode::UNSUPPORTED_MEDIA_TYPE
    );

    // Invalid slug bounds get 422.
    for slug in [String::new(), "a".repeat(129)] {
        let body = serde_json::json!({ "slug": slug }).to_string();
        let req = json_switch(None, Some(&cookie), Some(&csrf), &body);
        assert_eq!(
            fx.app.clone().oneshot(req).await.unwrap().status(),
            StatusCode::UNPROCESSABLE_ENTITY
        );
    }

    // Unknown and non-member tenants return 404 without rotating the session.
    for slug in ["no-such-org", "github-user-222"] {
        let body = serde_json::json!({ "slug": slug }).to_string();
        let req = json_switch(None, Some(&cookie), Some(&csrf), &body);
        let res = fx.app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::NOT_FOUND, "slug {slug}");
        assert!(res.headers().get(header::SET_COOKIE).is_none());
    }
    assert!(
        fx.store
            .resolve_session(&hash_session_token(BROWSER_TOKEN), fx.clock.now())
            .await
            .unwrap()
            .is_some()
    );
}

#[tokio::test]
async fn browser_tenant_switch_json_rotates_cookie_and_preserves_expiry() {
    let fx = setup_fixture(Some("https://factory.example.com")).await;
    fx.clock.advance_secs(3_600);

    let req = json_switch(
        Some("factory.example.com"),
        Some(&browser_cookie()),
        Some(&session_csrf()),
        r#"{"slug":"github-org-acme"}"#,
    );
    let res = fx.app.clone().oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(
        res.headers().get(header::CACHE_CONTROL).unwrap(),
        "no-store"
    );
    let set_cookie = res
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    for attr in [
        "HttpOnly",
        "SameSite=Lax",
        "Path=/;",
        "Secure",
        "Max-Age=39600",
    ] {
        assert!(set_cookie.contains(attr), "missing {attr} in {set_cookie}");
    }
    let new_token = extract_session_token(&set_cookie);
    assert_ne!(new_token, BROWSER_TOKEN);
    let body_text = String::from_utf8(
        axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(!body_text.contains(&new_token));
    assert!(!body_text.contains("access_token"));
    let body_json: serde_json::Value = serde_json::from_str(&body_text).unwrap();
    assert_eq!(body_json["tenant_slug"], "github-org-acme");
    assert_eq!(body_json["expires_in"], 39_600);

    assert!(
        fx.store
            .resolve_session(&hash_session_token(BROWSER_TOKEN), fx.clock.now())
            .await
            .unwrap()
            .is_none()
    );
    let resolved = fx
        .store
        .resolve_session(&hash_session_token(&new_token), fx.clock.now())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(resolved.tenant_id, fx.org_tenant_id);
    assert_eq!(resolved.expires_at, fx.original_expiry);
    assert_eq!(resolved.kind, SessionKind::Browser);
}

#[tokio::test]
async fn browser_tenant_switch_form_sanitizes_next_and_preserves_expiry() {
    let fx = setup_fixture(Some("https://factory.example.com")).await;
    fx.clock.advance_secs(1_800);

    let res = fx
        .app
        .clone()
        .oneshot(form_switch(
            Some("factory.example.com"),
            BROWSER_TOKEN,
            format!(
                "slug=github-org-acme&csrf_token={}&next=https://evil.example/steal",
                session_csrf()
            ),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    assert_eq!(res.headers().get(header::LOCATION).unwrap(), "/ui");
    let set_cookie = res
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    assert!(set_cookie.contains("Max-Age=41400"), "{set_cookie}");
    let rotated = extract_session_token(&set_cookie);
    let resolved = fx
        .store
        .resolve_session(&hash_session_token(&rotated), fx.clock.now())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(resolved.tenant_id, fx.org_tenant_id);
    assert_eq!(resolved.expires_at, fx.original_expiry);

    let csrf_2 = auth::csrf_token_for(hash_session_token(&rotated).as_str());
    let res = fx
        .app
        .oneshot(form_switch(
            Some("factory.example.com"),
            &rotated,
            format!("slug=github-user-111&csrf_token={csrf_2}&next=/ui/llm-providers"),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        res.headers().get(header::LOCATION).unwrap(),
        "/ui/llm-providers"
    );
    let token_2 = extract_session_token(
        res.headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap(),
    );
    let resolved_2 = fx
        .store
        .resolve_session(&hash_session_token(&token_2), fx.clock.now())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(resolved_2.tenant_id, fx.personal_tenant_id);
    assert_eq!(resolved_2.expires_at, fx.original_expiry);
}

async fn csrf_scope(app: &Router, token: &str) -> serde_json::Value {
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/ui/csrf")
                .header(header::COOKIE, format!("factory_session={token}"))
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

#[tokio::test]
async fn csrf_endpoint_reports_session_scope_across_tenant_switch() {
    let fx = setup_fixture(None).await;
    let resolved = fx
        .store
        .resolve_session(&hash_session_token(BROWSER_TOKEN), fx.clock.now())
        .await
        .unwrap()
        .unwrap();
    let before = csrf_scope(&fx.app, BROWSER_TOKEN).await;
    assert_eq!(before["csrf_token"], session_csrf());
    assert_eq!(before["tenant_slug"], "github-user-111");
    assert_eq!(
        before["draft_scope"],
        format!("{}:{}", resolved.user_id, fx.personal_tenant_id)
    );
    assert_eq!(before["tenant_id"], fx.personal_tenant_id.to_string());
    assert_eq!(before["user_id"], resolved.user_id.to_string());

    // Rotate into the org tenant; the scope must follow the new session so
    // the editor can tell it apart from the tenant it was opened in (#396).
    let res = fx
        .app
        .clone()
        .oneshot(json_switch(
            None,
            Some(&browser_cookie()),
            Some(&session_csrf()),
            r#"{"slug":"github-org-acme"}"#,
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let new_token = extract_session_token(
        res.headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap(),
    );
    let after = csrf_scope(&fx.app, &new_token).await;
    assert_eq!(after["tenant_slug"], "github-org-acme");
    assert_eq!(
        after["draft_scope"],
        format!("{}:{}", resolved.user_id, fx.org_tenant_id)
    );
    assert_ne!(before["draft_scope"], after["draft_scope"]);
}
