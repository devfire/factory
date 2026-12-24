//! `/v1` membership and local-account administration and `/auth/local/token`
//! against real Postgres.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod common;

use std::net::SocketAddr;
use std::sync::Arc;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::ConnectInfo;
use axum::http::{Method, Request, StatusCode, header};
use factory_api::middleware::LoginRateLimiter;
use factory_api::{ApiState, build_router};
use factory_core::identity::{ExternalIdentity, GroupSync, IdentityStore, TenantRole};
use factory_core::identity_admin::IdentityAdminStore;
use factory_core::local_auth::hash_password;
use factory_store_pg::PgStore;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

use common::{ALICE_TOKEN, fixed_now};

const PASSWORD: &str = "correct horse battery";

struct App {
    router: Router,
    store: Arc<PgStore>,
    pool: PgPool,
}

/// A deployment whose local operator is `admin`; the attempt budget is
/// generous unless a test lowers it.
async fn app_with(pool: PgPool, attempts: u32, local_login: bool) -> App {
    let store = common::pg_store(pool.clone());
    let mut state: ApiState = common::api_state_pg(store.clone(), false).await;
    state.config.local_login_enabled = local_login;
    state.config.local_operator = Some("admin".to_owned());
    state.config.login_limiter = LoginRateLimiter::new(attempts, Vec::new());
    store
        .upsert_local_user("admin", &hash_password(PASSWORD).unwrap(), fixed_now())
        .await
        .unwrap();
    App {
        router: build_router(state),
        store,
        pool,
    }
}

async fn app(pool: PgPool) -> App {
    app_with(pool, 1000, true).await
}

impl App {
    async fn call(
        &self,
        method: Method,
        uri: &str,
        token: Option<&str>,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let mut req = Request::builder()
            .method(method)
            .uri(uri)
            .extension(ConnectInfo(SocketAddr::from(([203, 0, 113, 7], 40_000))));
        if let Some(token) = token {
            req = req.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        let body = match body {
            Some(body) => {
                req = req.header(header::CONTENT_TYPE, "application/json");
                Body::from(body.to_string())
            }
            None => Body::empty(),
        };
        let res = self
            .router
            .clone()
            .oneshot(req.body(body).unwrap())
            .await
            .unwrap();
        let status = res.status();
        let bytes = to_bytes(res.into_body(), 1024 * 1024).await.unwrap();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    async fn get(&self, uri: &str, token: &str) -> (StatusCode, Value) {
        self.call(Method::GET, uri, Some(token), None).await
    }

    async fn post(&self, uri: &str, token: &str, body: Value) -> (StatusCode, Value) {
        self.call(Method::POST, uri, Some(token), Some(body)).await
    }

    async fn login(&self, username: &str, password: &str) -> (StatusCode, Value) {
        let body = json!({ "username": username, "password": password });
        self.call(Method::POST, "/auth/local/token", None, Some(body))
            .await
    }

    async fn token(&self, username: &str, password: &str) -> String {
        let (status, body) = self.login(username, password).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body["access_token"].as_str().unwrap().to_owned()
    }

    async fn create_user(&self, admin: &str, username: &str) -> Uuid {
        let body = json!({ "username": username, "password": PASSWORD });
        let (status, body) = self.post("/v1/local-users", admin, body).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        body["user_id"].as_str().unwrap().parse().unwrap()
    }

    async fn me(&self, token: &str) -> (Uuid, Uuid) {
        let (status, body) = self.get("/v1/me", token).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let id = |key: &str| body[key].as_str().unwrap().parse().unwrap();
        (id("user_id"), id("tenant_id"))
    }

    async fn alive(&self, token: &str) -> bool {
        self.get("/v1/me", token).await.0 == StatusCode::OK
    }

    /// Moves `token` onto `tenant`, returning the rotated token.
    async fn switch(&self, token: &str, tenant: Uuid) -> String {
        let body = json!({ "slug": tenant.to_string() });
        let (status, body) = self.post("/v1/auth/tenant/switch", token, body).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body["access_token"].as_str().unwrap().to_owned()
    }

    /// Signs a GitHub user into the `acme` organisation with `role` and
    /// returns a CLI token on that tenant.
    async fn org_user(&self, subject: &str, role: Option<TenantRole>) -> (String, Uuid, Uuid) {
        let token = format!("org-token-{subject}-{}", Uuid::new_v4());
        let groups: Vec<GroupSync> = role
            .map(|role| GroupSync {
                external_group_id: "9000".to_owned(),
                name: "acme".to_owned(),
                role,
            })
            .into_iter()
            .collect();
        let outcome = self
            .store
            .sync_login(
                "github",
                &ExternalIdentity {
                    subject: subject.to_owned(),
                    login: format!("user{subject}"),
                    email: None,
                },
                &groups,
                fixed_now(),
            )
            .await
            .unwrap();
        let tenant = outcome
            .memberships
            .iter()
            .find(|m| m.kind == "group")
            .map_or(outcome.personal_tenant_id, |m| m.tenant_id);
        self.store
            .create_session(&factory_core::identity::NewSession {
                token_sha256: factory_api::auth::hash_session_token(&token),
                user_id: outcome.user_id,
                tenant_id: tenant,
                kind: factory_core::identity::SessionKind::Cli,
                expires_at: fixed_now() + chrono::Duration::hours(1),
                created_at: fixed_now(),
            })
            .await
            .unwrap();
        (token, outcome.user_id, tenant)
    }

    async fn role_of(&self, user: Uuid, tenant: Uuid) -> Option<TenantRole> {
        self.store
            .list_user_tenants(user)
            .await
            .unwrap()
            .into_iter()
            .find(|m| m.tenant_id == tenant)
            .map(|m| m.role)
    }
}

fn members(tenant: Uuid) -> String {
    format!("/v1/tenants/{tenant}/memberships")
}

fn add(provider: &str, subject: &str, role: &str) -> Value {
    json!({ "provider": provider, "subject": subject, "role": role })
}

#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn headless_login_is_uniform_and_scoped(pool: PgPool) {
    let app = app(pool).await;
    let token = app.token("  Admin ", PASSWORD).await;
    let (_, me) = app.get("/v1/me", &token).await;
    assert_eq!(me["tenant_slug"], "local-user-admin");
    assert_eq!(me["role"], "owner");

    let wrong = app.login("admin", "not the password").await;
    let unknown = app.login("nobody", PASSWORD).await;
    let invalid = app.login("no such/user", PASSWORD).await;
    for (status, body) in [&wrong, &unknown, &invalid] {
        assert_eq!(*status, StatusCode::UNAUTHORIZED);
        assert_eq!(body["detail"], "invalid username or password");
    }
}

#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn cross_origin_logins_and_non_local_passwords_are_refused(pool: PgPool) {
    let app = app(pool).await;
    let request = Request::builder()
        .method(Method::POST)
        .uri("/auth/local/token")
        .header(header::HOST, "factory.test")
        .header(header::ORIGIN, "https://evil.example")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({ "username": "admin", "password": PASSWORD }).to_string(),
        ))
        .unwrap();
    let res = app.router.clone().oneshot(request).await.unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);

    // Alice signs in with GitHub: there is no password to change.
    let body = json!({ "current_password": PASSWORD, "new_password": "another password" });
    let (status, _) = app
        .call(
            Method::PUT,
            "/v1/me/password",
            Some(ALICE_TOKEN),
            Some(body),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn local_routes_are_absent_without_local_login(pool: PgPool) {
    let app = app_with(pool, 1000, false).await;
    assert_eq!(app.login("admin", PASSWORD).await.0, StatusCode::NOT_FOUND);
    assert_eq!(
        app.get("/v1/local-users", ALICE_TOKEN).await.0,
        StatusCode::NOT_FOUND
    );
    let body = json!({ "current_password": PASSWORD, "new_password": "another password" });
    let (status, _) = app
        .call(
            Method::PUT,
            "/v1/me/password",
            Some(ALICE_TOKEN),
            Some(body),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn login_and_password_change_share_one_attempt_budget(pool: PgPool) {
    let app = app_with(pool, 3, true).await;
    let token = app.token("admin", PASSWORD).await;
    assert_eq!(
        app.login("admin", "wrong password").await.0,
        StatusCode::UNAUTHORIZED
    );
    let guess = json!({ "current_password": "wrong password", "new_password": "another password" });
    let (status, _) = app
        .call(
            Method::PUT,
            "/v1/me/password",
            Some(&token),
            Some(guess.clone()),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = app
        .call(Method::PUT, "/v1/me/password", Some(&token), Some(guess))
        .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        app.login("admin", PASSWORD).await.0,
        StatusCode::TOO_MANY_REQUESTS
    );
}

#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn only_the_operator_manages_local_accounts(pool: PgPool) {
    let app = app(pool).await;
    let admin = app.token("admin", PASSWORD).await;
    app.create_user(&admin, "bob").await;
    let bob = app.token("bob", PASSWORD).await;

    // Bob and Alice own their personal tenants; that grants nothing here.
    let new = json!({ "username": "eve", "password": PASSWORD });
    let reset = json!({ "password": "attacker password" });
    for token in [bob.as_str(), ALICE_TOKEN] {
        for (method, uri, body) in [
            (Method::GET, "/v1/local-users", None),
            (Method::POST, "/v1/local-users", Some(new.clone())),
            (
                Method::PUT,
                "/v1/local-users/admin/password",
                Some(reset.clone()),
            ),
            (Method::POST, "/v1/local-users/admin/disable", None),
            (Method::POST, "/v1/local-users/admin/enable", None),
        ] {
            let (status, body) = app.call(method.clone(), uri, Some(token), body).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{method} {uri}: {body}");
        }
    }

    // Creating never overwrites, and the operator cannot bypass the
    // current-password check on itself.
    let taken = json!({ "username": "BOB", "password": "attacker password" });
    assert_eq!(
        app.post("/v1/local-users", &admin, taken).await.0,
        StatusCode::CONFLICT
    );
    assert!(app.alive(&bob).await);
    for (method, uri, body) in [
        (
            Method::PUT,
            "/v1/local-users/admin/password",
            Some(reset.clone()),
        ),
        (Method::POST, "/v1/local-users/admin/disable", None),
    ] {
        let (status, _) = app.call(method, uri, Some(&admin), body).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{uri}");
    }
    let (status, _) = app
        .call(
            Method::PUT,
            "/v1/local-users/nobody/password",
            Some(&admin),
            Some(reset),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let short = json!({ "username": "carol", "password": "short" });
    assert_eq!(
        app.post("/v1/local-users", &admin, short).await.0,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    let (_, list) = app.get("/v1/local-users", &admin).await;
    assert_eq!(list["users"].as_array().unwrap().len(), 2);
    assert!(!list.to_string().contains("argon2"), "{list}");
}

#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn password_change_reset_and_disable_end_sessions(pool: PgPool) {
    let app = app(pool).await;
    let admin = app.token("admin", PASSWORD).await;
    app.create_user(&admin, "bob").await;

    // Own change needs the current password and ends every session.
    let first = app.token("bob", PASSWORD).await;
    let second = app.token("bob", PASSWORD).await;
    let wrong = json!({ "current_password": "guess guess", "new_password": "second password" });
    let (status, _) = app
        .call(Method::PUT, "/v1/me/password", Some(&first), Some(wrong))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(app.alive(&second).await);
    let change = json!({ "current_password": PASSWORD, "new_password": "second password" });
    let (status, _) = app
        .call(Method::PUT, "/v1/me/password", Some(&first), Some(change))
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert!(!app.alive(&first).await && !app.alive(&second).await);
    assert_eq!(app.login("bob", PASSWORD).await.0, StatusCode::UNAUTHORIZED);

    // Operator reset.
    let session = app.token("bob", "second password").await;
    let (status, _) = app
        .call(
            Method::PUT,
            "/v1/local-users/bob/password",
            Some(&admin),
            Some(json!({ "password": "third password" })),
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert!(!app.alive(&session).await);

    // Disable, then enable.
    let session = app.token("bob", "third password").await;
    let (status, body) = app
        .call(
            Method::POST,
            "/v1/local-users/bob/disable",
            Some(&admin),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["disabled"], true);
    assert!(!app.alive(&session).await);
    let refused = app.login("bob", "third password").await;
    assert_eq!(refused.0, StatusCode::UNAUTHORIZED);
    assert_eq!(refused.1["detail"], "invalid username or password");
    let (status, _) = app
        .call(
            Method::POST,
            "/v1/local-users/bob/enable",
            Some(&admin),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(!app.alive(&session).await, "enabling revives no session");
    app.token("bob", "third password").await;

    let (_, me) = app.get("/v1/me", &admin).await;
    let audit = format!(
        "/v1/tenants/{}/membership-audit",
        me["tenant_id"].as_str().unwrap()
    );
    let (_, events) = app.get(&audit, &admin).await;
    let events = events.to_string();
    for event in [
        "account_created",
        "password_reset",
        "account_disabled",
        "account_enabled",
    ] {
        assert!(events.contains(event), "{event}: {events}");
    }
}

#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn a_session_is_not_minted_from_a_superseded_password(pool: PgPool) {
    let app = app(pool).await;
    let old = app
        .store
        .local_password_hash("admin")
        .await
        .unwrap()
        .unwrap();
    let user_id = app.store.local_user_id("admin").await.unwrap().unwrap();
    let tenant_id = app.store.list_user_tenants(user_id).await.unwrap()[0].tenant_id;
    app.store
        .upsert_local_user("admin", "new-hash", fixed_now())
        .await
        .unwrap();
    let session = factory_core::identity::NewSession {
        token_sha256: factory_api::auth::hash_session_token("late"),
        user_id,
        tenant_id,
        kind: factory_core::identity::SessionKind::Cli,
        expires_at: fixed_now() + chrono::Duration::hours(1),
        created_at: fixed_now(),
    };
    assert!(
        !app.store
            .create_local_session("admin", &old, &session)
            .await
            .unwrap()
    );
    assert!(!app.alive("late").await);
}

#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn personal_tenants_are_closed_except_to_the_operator(pool: PgPool) {
    let app = app(pool).await;
    let admin = app.token("admin", PASSWORD).await;
    let bob_id = app.create_user(&admin, "bob").await;
    let bob = app.token("bob", PASSWORD).await;
    let (_, bob_tenant) = app.me(&bob).await;
    let (admin_id, admin_tenant) = app.me(&admin).await;

    // Same refusal whether or not the account exists.
    for subject in ["admin", "nobody"] {
        let (status, body) = app
            .post(&members(bob_tenant), &bob, add("local", subject, "member"))
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    }
    // Another tenant is invisible.
    for uri in [
        members(admin_tenant),
        format!("{}/{admin_id}", members(admin_tenant)),
    ] {
        let (status, _) = app.call(Method::DELETE, &uri, Some(&bob), None).await;
        assert!(
            matches!(
                status,
                StatusCode::NOT_FOUND | StatusCode::METHOD_NOT_ALLOWED
            ),
            "{uri}: {status}"
        );
    }
    assert_eq!(
        app.get(&members(admin_tenant), &bob).await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        app.post(&members(admin_tenant), &bob, add("local", "bob", "admin"))
            .await
            .0,
        StatusCode::NOT_FOUND
    );

    // The operator shares its workspace.
    let (status, body) = app
        .post(&members(admin_tenant), &admin, add("local", "bob", "admin"))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["source"], "grant");
    assert_eq!(
        app.post(
            &members(admin_tenant),
            &admin,
            add("local", "bob", "member")
        )
        .await
        .0,
        StatusCode::CONFLICT
    );
    let bob_here = app
        .switch(&app.token("bob", PASSWORD).await, admin_tenant)
        .await;

    // An admin there cannot touch the owner, or become one.
    let owner = format!("{}/{admin_id}", members(admin_tenant));
    let own = format!("{}/{bob_id}", members(admin_tenant));
    let (status, _) = app
        .call(Method::DELETE, &owner, Some(&bob_here), None)
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    for uri in [&owner, &own] {
        let (status, _) = app
            .call(
                Method::PATCH,
                uri,
                Some(&bob_here),
                Some(json!({ "role": "owner" })),
            )
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{uri}");
    }
    // Nor can the owner be removed from their own personal tenant.
    let (status, _) = app.call(Method::DELETE, &owner, Some(&admin), None).await;
    assert_eq!(status, StatusCode::CONFLICT);

    // Removal ends the sessions there, and only there; adding back does not
    // revive them.
    let (status, body) = app.call(Method::DELETE, &own, Some(&admin), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["sessions_revoked"], 1);
    assert!(!app.alive(&bob_here).await);
    assert!(app.alive(&bob).await);
    let (status, _) = app
        .post(
            &members(admin_tenant),
            &admin,
            add("local", "bob", "member"),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    assert!(!app.alive(&bob_here).await);

    // A member reads and writes nothing.
    let member = app.switch(&bob, admin_tenant).await;
    assert_eq!(
        app.get(&members(admin_tenant), &member).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        app.post(
            &members(admin_tenant),
            &member,
            add("local", "bob", "admin")
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    let (status, _) = app.call(Method::DELETE, &own, Some(&member), None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn manual_changes_survive_provider_logins(pool: PgPool) {
    let app = app(pool).await;
    let (boss, _, org) = app.org_user("1", Some(TenantRole::Admin)).await;
    let (_, removed, _) = app.org_user("2", Some(TenantRole::Member)).await;
    let (_, demoted, _) = app.org_user("3", Some(TenantRole::Admin)).await;
    app.org_user("4", None).await;

    let (status, _) = app
        .call(
            Method::DELETE,
            &format!("{}/{removed}", members(org)),
            Some(&boss),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, body) = app
        .call(
            Method::PATCH,
            &format!("{}/{demoted}", members(org)),
            Some(&boss),
            Some(json!({ "role": "member" })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["source"], "override");
    let (status, _) = app
        .post(&members(org), &boss, add("github", "4", "member"))
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, _) = app
        .post(&members(org), &boss, add("github", "5", "member"))
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "only existing accounts");
    let (status, _) = app
        .post(&members(org), &boss, add("github", "2", "owner"))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Logging in again changes none of it.
    app.org_user("2", Some(TenantRole::Member)).await;
    app.org_user("3", Some(TenantRole::Admin)).await;
    app.org_user("4", None).await;
    assert_eq!(app.role_of(removed, org).await, None);
    assert_eq!(app.role_of(demoted, org).await, Some(TenantRole::Member));
    let (_, list) = app.get(&members(org), &boss).await;
    assert_eq!(list["members"].as_array().unwrap().len(), 3, "{list}");

    // An override does not outlive leaving the organisation; a grant does.
    let (_, _, personal) = app.org_user("3", None).await;
    assert_ne!(personal, org);
    assert_eq!(app.role_of(demoted, org).await, None);

    // Granting a removed user again restores them.
    let (status, _) = app
        .post(&members(org), &boss, add("github", "2", "member"))
        .await;
    assert_eq!(status, StatusCode::CREATED);
    app.org_user("2", Some(TenantRole::Member)).await;
    assert_eq!(app.role_of(removed, org).await, Some(TenantRole::Member));
}

#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn concurrent_demotions_keep_one_admin(pool: PgPool) {
    let app = app(pool).await;
    for round in 0..5 {
        let (a, a_id, org) = app.org_user("1", Some(TenantRole::Admin)).await;
        let (b, b_id, _) = app.org_user("2", Some(TenantRole::Admin)).await;
        let demote = json!({ "role": "member" });
        let (uri_a, uri_b) = (
            format!("{}/{a_id}", members(org)),
            format!("{}/{b_id}", members(org)),
        );
        let (first, second) = tokio::join!(
            app.call(Method::PATCH, &uri_b, Some(&a), Some(demote.clone())),
            app.call(Method::PATCH, &uri_a, Some(&b), Some(demote.clone())),
        );
        let succeeded = [first.0, second.0]
            .iter()
            .filter(|s| **s == StatusCode::OK)
            .count();
        assert_eq!(succeeded, 1, "round {round}: {first:?} {second:?}");
        let admins = [app.role_of(a_id, org).await, app.role_of(b_id, org).await]
            .into_iter()
            .filter(|r| *r == Some(TenantRole::Admin))
            .count();
        assert_eq!(admins, 1);
        // Restore both for the next round.
        sqlx::query("UPDATE tenant_memberships SET role = 'admin', source = 'provider' WHERE tenant_id = $1")
            .bind(org)
            .execute(&app.pool)
            .await
            .unwrap();
    }
    // The sole admin cannot leave either.
    let (a, a_id, org) = app.org_user("1", Some(TenantRole::Admin)).await;
    let (_, b_id, _) = app.org_user("2", Some(TenantRole::Member)).await;
    sqlx::query("UPDATE tenant_memberships SET role = 'member', source = 'provider' WHERE tenant_id = $1 AND user_id = $2")
        .bind(org)
        .bind(b_id)
        .execute(&app.pool)
        .await
        .unwrap();
    let uri = format!("{}/{a_id}", members(org));
    let (status, _) = app.call(Method::DELETE, &uri, Some(&a), None).await;
    assert_eq!(status, StatusCode::CONFLICT);
    let demote = Some(json!({ "role": "member" }));
    let (status, _) = app.call(Method::PATCH, &uri, Some(&a), demote).await;
    assert_eq!(status, StatusCode::CONFLICT);
}

#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn the_last_admin_of_a_shared_tenant_cannot_be_disabled(pool: PgPool) {
    let app = app(pool).await;
    let admin = app.token("admin", PASSWORD).await;
    let (_, admin_tenant) = app.me(&admin).await;
    let bob_id = app.create_user(&admin, "bob").await;
    app.store
        .grant_tenant_access("legacy", "local", "bob", TenantRole::Owner, fixed_now())
        .await
        .unwrap();

    let disable = "/v1/local-users/bob/disable";
    let (status, body) = app.call(Method::POST, disable, Some(&admin), None).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");

    // With a second owner it can, and that owner is then the last one.
    let carol_id = app.create_user(&admin, "carol").await;
    app.store
        .grant_tenant_access("legacy", "local", "carol", TenantRole::Owner, fixed_now())
        .await
        .unwrap();
    let (status, _) = app.call(Method::POST, disable, Some(&admin), None).await;
    assert_eq!(status, StatusCode::OK);
    let legacy = Uuid::parse_str("00000000-0000-4000-8000-000000000001").unwrap();
    let carol = app
        .switch(&app.token("carol", PASSWORD).await, legacy)
        .await;
    for (method, uri, body) in [
        (
            Method::DELETE,
            format!("{}/{carol_id}", members(legacy)),
            None,
        ),
        (
            Method::PATCH,
            format!("{}/{carol_id}", members(legacy)),
            Some(json!({ "role": "member" })),
        ),
    ] {
        let (status, body) = app.call(method, &uri, Some(&carol), body).await;
        assert_eq!(
            status,
            StatusCode::CONFLICT,
            "disabled owners do not count: {body}"
        );
    }
    let (status, _) = app
        .call(
            Method::DELETE,
            &format!("{}/{bob_id}", members(legacy)),
            Some(&carol),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_ne!(admin_tenant, legacy);
}
