//! `/v1/forge/connections` and `/v1/repositories` end to end, against a fake
//! GitHub App (issue #145).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod common;

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use common::fakes::FakeForge;
use factory_api::{ApiState, forge_connect};
use factory_core::forge::{
    ForgeAccountType, ForgeConnectApi, ForgeError, ForgeRepository, RepositoryGrant,
    VerifiedInstallation,
};
use factory_core::identity::{NewSession, SessionKind};
use factory_core::ids::CommitSha;
use factory_core::repository::RepositoryStore;
use sqlx::PgPool;
use tower::ServiceExt;
use url::Url;

async fn request(
    app: &axum::Router,
    method: &str,
    uri: &str,
    token: &str,
    body: Option<serde_json::Value>,
) -> (StatusCode, String, serde_json::Value) {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header("idempotency-key", uuid::Uuid::new_v4().to_string());
    let body = match body {
        Some(value) => {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
            Body::from(value.to_string())
        }
        None => Body::empty(),
    };
    let resp = app
        .clone()
        .oneshot(builder.body(body).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let content_type = resp
        .headers()
        .get(header::CONTENT_TYPE)
        .map_or_default(|v| v.to_str().unwrap().to_owned());
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let json = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    (status, content_type, json)
}

async fn state(pool: PgPool) -> ApiState {
    let store = common::pg_store(pool);
    let mut state = common::api_state_pg(store, false).await;
    state.set_forge(Some(Arc::new(FakeForge)));
    state
}

/// Starts a connect over HTTP and returns the OAuth `state` it issued.
async fn authorize(app: &axum::Router, token: &str) -> String {
    let (status, _, body) =
        request(app, "POST", "/v1/forge/connections/authorize", token, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let url = Url::parse(body["authorize_url"].as_str().unwrap()).unwrap();
    url.query_pairs()
        .find(|(k, _)| k == "state")
        .unwrap()
        .1
        .into_owned()
}

#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn connect_register_and_run_stay_inside_one_tenant(pool: PgPool) {
    let state = state(pool).await;
    let app = common::build_router(state.clone());
    let alice = common::seeded_auth_for(&state, "111", "alice").await;
    let bob = common::seeded_auth_for(&state, "222", "bob").await;

    // Another user cannot finish alice's connect, and doing so does not burn it.
    let oauth_state = authorize(&app, common::ALICE_TOKEN).await;
    let stolen = forge_connect::complete(&state, &bob, "admin", &oauth_state).await;
    assert_eq!(stolen.unwrap_err().status, StatusCode::BAD_REQUEST);
    let connection = forge_connect::complete(&state, &alice, "admin", &oauth_state)
        .await
        .unwrap()
        .remove(0);
    // Connecting again returns the same connection.
    let again = authorize(&app, common::ALICE_TOKEN).await;
    let repeated = forge_connect::complete(&state, &alice, "admin", &again)
        .await
        .unwrap();
    assert_eq!(repeated[0].id, connection.id);
    // Without admin rights on the account, nothing is connected.
    let bobs_state = authorize(&app, common::BOB_TOKEN).await;
    let denied = forge_connect::complete(&state, &bob, "member", &bobs_state).await;
    assert_eq!(denied.unwrap_err().status, StatusCode::FORBIDDEN);

    let create =
        |name: &str| serde_json::json!({ "connection_id": connection.id.as_uuid(), "name": name });
    let (status, content_type, _) = request(
        &app,
        "POST",
        "/v1/repositories",
        common::BOB_TOKEN,
        Some(create("app")),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(content_type, "application/problem+json");
    let (status, _, _) = request(
        &app,
        "POST",
        "/v1/repositories",
        common::ALICE_TOKEN,
        Some(create("missing")),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    let (status, _, repository) = request(
        &app,
        "POST",
        "/v1/repositories",
        common::ALICE_TOKEN,
        Some(create("app")),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{repository}");
    assert_eq!(repository["clone_url"], "https://github.com/acme/app.git");
    assert_eq!(repository["run_access"]["mode"], "members");
    let id = repository["id"].as_str().unwrap().to_owned();

    let uri = format!("/v1/repositories/{id}");
    let (status, _, updated) = request(
        &app,
        "PATCH",
        &uri,
        common::ALICE_TOKEN,
        Some(serde_json::json!({
            "environment": { "REGION": "eu" },
            "run_access": { "mode": "admins" }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{updated}");
    assert_eq!(updated["environment"]["REGION"], "eu");
    let (status, _, _) = request(
        &app,
        "PATCH",
        &uri,
        common::ALICE_TOKEN,
        Some(serde_json::json!({ "limits": { "max_transitions": 0 } })),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

    let run = serde_json::json!({
        "repository_id": id,
        "base_commit_sha": "a".repeat(40),
        "prompt": "do it",
        "workflow_yaml": "version: \"1\"\nname: demo\nstart_at: Done\nstates:\n  Done:\n    type: succeed\n",
    });
    let (status, _, _) = request(
        &app,
        "POST",
        "/v1/runs",
        common::BOB_TOKEN,
        Some(run.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _, created) = request(
        &app,
        "POST",
        "/v1/runs",
        common::ALICE_TOKEN,
        Some(run.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(created["repository_id"], id);
    assert_eq!(created["requested_by"], "alice");

    // Omitting both workflow_id and workflow_yaml on a repository run is rejected.
    let mut no_workflow = run.clone();
    no_workflow.as_object_mut().unwrap().remove("workflow_yaml");
    let (status, _, _) = request(
        &app,
        "POST",
        "/v1/runs",
        common::ALICE_TOKEN,
        Some(no_workflow),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

    // Exactly one of the two targets.
    let mut both = run;
    both["repo_url"] = "https://github.com/acme/app.git".into();
    let (status, _, _) = request(&app, "POST", "/v1/runs", common::ALICE_TOKEN, Some(both)).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

    for (token, expected) in [(common::BOB_TOKEN, 0), (common::ALICE_TOKEN, 1)] {
        let (_, _, list) = request(&app, "GET", "/v1/repositories", token, None).await;
        assert_eq!(list["repositories"].as_array().unwrap().len(), expected);
    }
    let (status, _, _) = request(&app, "DELETE", &uri, common::ALICE_TOKEN, None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _, _) = request(&app, "GET", &uri, common::ALICE_TOKEN, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn without_a_github_app_connecting_is_unavailable(pool: PgPool) {
    let mut state = state(pool).await;
    state.set_forge(None);
    let app = common::build_router(state);
    let (status, content_type, _) = request(
        &app,
        "POST",
        "/v1/forge/connections/authorize",
        common::ALICE_TOKEN,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(content_type, "application/problem+json");
}

/// Alice's registered repository `acme/app`, and its id.
async fn registered(app: &axum::Router, state: &ApiState) -> String {
    let alice = common::seeded_auth_for(state, "111", "alice").await;
    let oauth_state = authorize(app, common::ALICE_TOKEN).await;
    let connection = forge_connect::complete(state, &alice, "admin", &oauth_state)
        .await
        .unwrap()
        .remove(0);
    let body = serde_json::json!({ "connection_id": connection.id.as_uuid(), "name": "app" });
    let (status, _, repository) = request(
        app,
        "POST",
        "/v1/repositories",
        common::ALICE_TOKEN,
        Some(body),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{repository}");
    repository["id"].as_str().unwrap().to_owned()
}

#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn refs_resolve_only_for_callers_who_may_run_the_repository(pool: PgPool) {
    let state = state(pool.clone()).await;
    let app = common::build_router(state.clone());
    let id = registered(&app, &state).await;
    let uri = |reference: &str| format!("/v1/repositories/{id}/commit?ref={reference}");

    let (status, _, resolved) = request(
        &app,
        "GET",
        &uri("refs/heads/main"),
        common::ALICE_TOKEN,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{resolved}");
    assert_eq!(resolved["ref"], "refs/heads/main");
    assert_eq!(resolved["base_commit_sha"], "a".repeat(40));
    for bad in ["nope", "..%2F..%2Fuser", "refs/pull/1/head", "-x", "a%3Fb"] {
        let (status, _, _) = request(&app, "GET", &uri(bad), common::ALICE_TOKEN, None).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{bad}");
    }

    // Another tenant learns nothing, not even that the ref is invalid.
    for reference in ["main", "-x"] {
        let (status, _, _) = request(&app, "GET", &uri(reference), common::BOB_TOKEN, None).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    // A member of the tenant resolves only while permitted to start runs.
    let alice = common::seeded_auth_for(&state, "111", "alice").await;
    let bob = common::seeded_auth_for(&state, "222", "bob").await;
    sqlx::query(
        "INSERT INTO tenant_memberships (tenant_id, user_id, role, synced_at) VALUES ($1,$2,'member',$3)",
    )
    .bind(alice.tenant_id)
    .bind(bob.user_id)
    .bind(common::fixed_now())
    .execute(&pool)
    .await
    .unwrap();
    let member = "member-cli-token-value-000000";
    state
        .browser_login()
        .identity_store
        .create_session(&NewSession {
            token_sha256: factory_api::auth::hash_session_token(member),
            user_id: bob.user_id,
            tenant_id: alice.tenant_id,
            kind: SessionKind::Cli,
            expires_at: common::fixed_now() + chrono::Duration::days(1),
            created_at: common::fixed_now(),
        })
        .await
        .unwrap();
    let (status, _, body) = request(&app, "GET", &uri("main"), member, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, _, _) = request(
        &app,
        "PATCH",
        &format!("/v1/repositories/{id}"),
        common::ALICE_TOKEN,
        Some(serde_json::json!({ "run_access": { "mode": "admins" } })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, _) = request(&app, "GET", &uri("main"), member, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let mut without_app = state.clone();
    without_app.set_forge(None);
    let (status, _, _) = request(
        &common::build_router(without_app),
        "GET",
        &uri("main"),
        common::ALICE_TOKEN,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
}

#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn available_repositories_discover_and_pick(pool: PgPool) {
    let store = common::pg_store(pool.clone());
    let state = state(pool).await;
    let app = common::build_router(state.clone());
    let alice = common::seeded_auth_for(&state, "111", "alice").await;
    let oauth_state = authorize(&app, common::ALICE_TOKEN).await;
    let connection = forge_connect::complete(&state, &alice, "admin", &oauth_state)
        .await
        .unwrap()
        .remove(0);
    let uri = format!(
        "/v1/forge/connections/{}/available-repositories",
        connection.id.as_uuid()
    );

    let (status, _, available) = request(&app, "GET", &uri, common::ALICE_TOKEN, None).await;
    assert_eq!(status, StatusCode::OK, "{available}");
    assert_eq!(available["repositories"][0]["name"], "listed");

    let bulk = |names: serde_json::Value| {
        request(
            &app,
            "POST",
            "/v1/repositories/bulk",
            common::ALICE_TOKEN,
            Some(serde_json::json!({
                "connection_id": connection.id.as_uuid(),
                "names": names,
            })),
        )
    };
    let (status, _, created) = bulk(serde_json::json!(["listed"])).await;
    assert_eq!(status, StatusCode::OK, "{created}");
    assert_eq!(created["results"].as_array().unwrap().len(), 1);
    assert_eq!(created["results"][0]["outcome"], "registered");

    // One inaccessible name fails on its own; the repeat of the same
    // request succeeds, reporting the registered name as already there.
    let (status, _, mixed) = bulk(serde_json::json!(["listed", "missing"])).await;
    assert_eq!(status, StatusCode::OK, "{mixed}");
    assert_eq!(mixed["results"][0]["outcome"], "already_registered");
    assert_eq!(mixed["results"][1]["outcome"], "failed");
    assert!(
        mixed["results"][1]["error"]
            .as_str()
            .unwrap()
            .contains("cannot access")
    );

    // Registered repos no longer appear as available.
    let (_, _, available) = request(&app, "GET", &uri, common::ALICE_TOKEN, None).await;
    assert_eq!(available["repositories"].as_array().unwrap().len(), 0);

    // A second connection does not see the first connection's
    // registrations: the repository stays available there and can be
    // registered again under it.
    let second = store
        .insert_connection(
            &alice,
            "github.com",
            &VerifiedInstallation {
                installation_id: 43,
                account_id: 8,
                account_login: "acme".to_owned(),
                account_type: ForgeAccountType::Organization,
            },
            common::fixed_now(),
        )
        .await
        .unwrap();
    let uri2 = format!(
        "/v1/forge/connections/{}/available-repositories",
        second.id.as_uuid()
    );
    let (status, _, available) = request(&app, "GET", &uri2, common::ALICE_TOKEN, None).await;
    assert_eq!(status, StatusCode::OK, "{available}");
    assert_eq!(available["repositories"].as_array().unwrap().len(), 1);
    let (status, _, created) = request(
        &app,
        "POST",
        "/v1/repositories/bulk",
        common::ALICE_TOKEN,
        Some(serde_json::json!({
            "connection_id": second.id.as_uuid(),
            "names": ["listed"],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{created}");
    assert_eq!(created["results"][0]["outcome"], "registered");

    let (status, _, _) = bulk(serde_json::json!([])).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

    // Bob is admin of his own tenant, not alice's: cross-tenant ids 404.
    let (status, _, _) = request(&app, "GET", &uri, common::BOB_TOKEN, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn available_repositories_revoked_access_is_conflict(pool: PgPool) {
    let store = common::pg_store(pool.clone());
    let state = state(pool).await;
    let app = common::build_router(state.clone());
    let alice = common::seeded_auth_for(&state, "111", "alice").await;
    let revoked = store
        .insert_connection(
            &alice,
            "github.com",
            &VerifiedInstallation {
                installation_id: 999,
                account_id: 9,
                account_login: "acme".to_owned(),
                account_type: ForgeAccountType::Organization,
            },
            common::fixed_now(),
        )
        .await
        .unwrap();
    let uri = format!(
        "/v1/forge/connections/{}/available-repositories",
        revoked.id.as_uuid()
    );
    let (status, _, body) = request(&app, "GET", &uri, common::ALICE_TOKEN, None).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
}

/// A forge where `acme/app` was deleted and recreated: looking it up by
/// name yields forge id 1, but the installation listing reports the
/// recreated repository with forge id 2 (#422).
#[derive(Debug)]
struct RecreatedForge;

#[async_trait::async_trait]
impl ForgeConnectApi for RecreatedForge {
    fn host(&self) -> &'static str {
        "github.com"
    }

    fn app_slug(&self) -> &'static str {
        "factory"
    }

    fn authorize_url(&self, state: &str, pkce_challenge: &str) -> Url {
        Url::parse_with_params(
            "https://github.com/login/oauth/authorize",
            [("state", state), ("code_challenge", pkce_challenge)],
        )
        .unwrap()
    }

    fn install_url(&self) -> Url {
        Url::parse("https://github.com/apps/factory/installations/new").unwrap()
    }

    async fn verify_installations(
        &self,
        code: &str,
        _pkce_verifier: &str,
    ) -> Result<Vec<VerifiedInstallation>, ForgeError> {
        if code != "admin" {
            return Err(ForgeError::NotAdministrator);
        }
        Ok(vec![VerifiedInstallation {
            installation_id: 42,
            account_id: 7,
            account_login: "acme".to_owned(),
            account_type: ForgeAccountType::Organization,
        }])
    }

    async fn find_repository(
        &self,
        _installation_id: i64,
        owner: &str,
        name: &str,
    ) -> Result<ForgeRepository, ForgeError> {
        Ok(ForgeRepository {
            forge_repository_id: 1,
            owner: owner.to_owned(),
            name: name.to_owned(),
            clone_url: format!("https://github.com/{owner}/{name}.git"),
        })
    }

    async fn list_installation_repositories(
        &self,
        _installation_id: i64,
    ) -> Result<Vec<ForgeRepository>, ForgeError> {
        Ok(vec![ForgeRepository {
            forge_repository_id: 2,
            owner: "acme".to_owned(),
            name: "app".to_owned(),
            clone_url: "https://github.com/acme/app.git".to_owned(),
        }])
    }

    async fn resolve_commit(
        &self,
        _grant: &RepositoryGrant,
        _reference: &str,
    ) -> Result<CommitSha, ForgeError> {
        Err(ForgeError::RepositoryNotAccessible)
    }
}

#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn recreated_repository_is_reported_as_registered(pool: PgPool) {
    let store = common::pg_store(pool);
    let mut state = common::api_state_pg(store, false).await;
    state.set_forge(Some(Arc::new(RecreatedForge)));
    let app = common::build_router(state.clone());
    let alice = common::seeded_auth_for(&state, "111", "alice").await;
    let oauth_state = authorize(&app, common::ALICE_TOKEN).await;
    let connection = forge_connect::complete(&state, &alice, "admin", &oauth_state)
        .await
        .unwrap()
        .remove(0);

    // Register `acme/app` under its original forge id.
    let (status, _, created) = request(
        &app,
        "POST",
        "/v1/repositories",
        common::ALICE_TOKEN,
        Some(serde_json::json!({
            "connection_id": connection.id.as_uuid(),
            "name": "app",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");

    // The recreated repository (new forge id, same owner+name) must
    // not be offered as available.
    let uri = format!(
        "/v1/forge/connections/{}/available-repositories",
        connection.id.as_uuid()
    );
    let (status, _, available) = request(&app, "GET", &uri, common::ALICE_TOKEN, None).await;
    assert_eq!(status, StatusCode::OK, "{available}");
    assert_eq!(available["repositories"].as_array().unwrap().len(), 0);
}
