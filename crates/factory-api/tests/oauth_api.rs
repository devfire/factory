#![allow(clippy::unwrap_used, clippy::expect_used)]
//! `/v1` authorization of interactive LLM providers and MCP servers: roles,
//! tenancy and the typed client. The browser half is tested in `factory-web`.

mod common;

use std::sync::Arc;

use async_trait::async_trait;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use factory_api::client::FactoryClient;
use factory_api::error::ProblemDetails;
use factory_api::mcp_engine::{McpOAuth, McpOAuthEngine, ResolvedMcpOAuth};
use factory_api::mcp_oauth_client::ExchangedTokens;
use factory_api::{ApiState, build_router};
use factory_core::identity::{AuthContext, IdentityStore, NewSession, SessionKind};
use factory_core::llm_crypto::{SecretEncryption, generate_keypair};
use factory_core::llm_provider::{LlmProviderKind, LlmProviderStore, NewLlmProviderConnection};
use factory_core::mcp::{
    McpAuthMode, McpEndpointUrl, McpOAuthMetadata, McpServerId, McpServerName, McpServerRecord,
    McpTransport, NewMcpServer,
};
use factory_core::mcp_oauth::OperatorOAuthClientRegistry;
use secrecy::SecretString;
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

struct FakeEngine;

#[async_trait]
impl McpOAuthEngine for FakeEngine {
    async fn resolve_plan(
        &self,
        _server: &McpServerRecord,
        _callback_url: &str,
    ) -> Result<ResolvedMcpOAuth, String> {
        Ok(ResolvedMcpOAuth {
            authorization_endpoint: "https://auth.example/authorize".to_owned(),
            metadata: McpOAuthMetadata {
                client_id: Some("cid".to_owned()),
                ..serde_json::from_str("{}").unwrap()
            },
        })
    }

    async fn exchange(
        &self,
        _metadata: &McpOAuthMetadata,
        _code: &str,
        _redirect_uri: &str,
        _code_verifier: &str,
        _profile_secret: Option<&SecretString>,
    ) -> Result<ExchangedTokens, String> {
        Err("not exchanged by these tests".to_owned())
    }
}

const MEMBER_TOKEN: &str = "member-secret-token-12345678";

struct Fixture {
    state: ApiState,
    alice: AuthContext,
    bob: AuthContext,
    oauth_server: Uuid,
    open_server: Uuid,
    connection: Uuid,
}

async fn create_server(
    state: &ApiState,
    auth: &AuthContext,
    name: &str,
    auth_mode: McpAuthMode,
) -> Uuid {
    let id = Uuid::new_v4();
    state
        .mcp_store
        .create_mcp_server(
            auth,
            &NewMcpServer {
                id: McpServerId(id),
                name: McpServerName::parse(name).unwrap(),
                transport: McpTransport::Http,
                endpoint_url: McpEndpointUrl::parse("https://mcp.example.com/mcp").unwrap(),
                auth_mode,
                oauth_scopes: None,
                oauth_client_profile: None,
            },
            common::fixed_now(),
        )
        .await
        .unwrap();
    id
}

/// Alice owns the objects; Bob owns another tenant; a member shares Alice's.
async fn fixture(pool: PgPool) -> Fixture {
    let store = common::pg_store(pool.clone());
    let mut state = common::api_state_pg(store.clone(), false).await;
    let (public_key, _) = generate_keypair();
    state.secret_sealer = Some(SecretEncryption::from_base64("v1", &public_key).unwrap());
    state.mcp_oauth = Some(McpOAuth::with_engine(
        store.clone(),
        Arc::new(FakeEngine),
        Arc::new(OperatorOAuthClientRegistry::empty()),
    ));
    let alice = common::seeded_auth_for(&state, "111", "alice").await;
    let bob = common::seeded_auth_for(&state, "222", "bob").await;

    let member = common::seeded_auth(&store, "333", "carol").await;
    sqlx::query(
        "INSERT INTO tenant_memberships (tenant_id, user_id, role, synced_at) \
         VALUES ($1,$2,'member',$3)",
    )
    .bind(alice.tenant_id)
    .bind(member.user_id)
    .bind(common::fixed_now())
    .execute(&pool)
    .await
    .unwrap();
    store
        .create_session(&NewSession {
            token_sha256: factory_api::auth::hash_session_token(MEMBER_TOKEN),
            user_id: member.user_id,
            tenant_id: alice.tenant_id,
            kind: SessionKind::Cli,
            expires_at: common::fixed_now() + chrono::Duration::days(1),
            created_at: common::fixed_now(),
        })
        .await
        .unwrap();

    let oauth_server = create_server(&state, &alice, "remote", McpAuthMode::OAuth2).await;
    let open_server = create_server(&state, &alice, "public", McpAuthMode::None).await;
    let connection = Uuid::new_v4();
    store
        .insert_connection(
            &alice,
            &NewLlmProviderConnection {
                id: connection,
                kind: LlmProviderKind::openrouter(),
                display_name: "OpenRouter".to_owned(),
                key_label: None,
                account_label: None,
                config_json: serde_json::json!({}),
                secret_encrypted: Some(vec![1]),
                key_id: Some("v1".to_owned()),
                provider_expires_at: None,
            },
            common::fixed_now(),
        )
        .await
        .unwrap();
    Fixture {
        state,
        alice,
        bob,
        oauth_server,
        open_server,
        connection,
    }
}

async fn post(state: &ApiState, path: &str, token: Option<&str>, host: &str) -> (u16, String) {
    let mut builder = Request::builder()
        .method("POST")
        .uri(path)
        .header(header::HOST, host);
    if let Some(token) = token {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    let resp = build_router(state.clone())
        .oneshot(builder.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    if status != StatusCode::OK {
        assert_eq!(
            resp.headers().get(header::CONTENT_TYPE).unwrap(),
            "application/problem+json",
            "{path} -> {status}"
        );
    }
    let body = axum::body::to_bytes(resp.into_body(), 64 * 1024)
        .await
        .unwrap();
    (status.as_u16(), String::from_utf8_lossy(&body).into_owned())
}

async fn pending(pool: &PgPool) -> i64 {
    sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM llm_oauth_auth_requests) \
              + (SELECT count(*) FROM mcp_oauth_auth_requests)",
    )
    .fetch_one(pool)
    .await
    .unwrap()
}

fn paths(f: &Fixture) -> [String; 3] {
    [
        "/v1/llm-providers/openrouter/authorize".to_owned(),
        format!("/v1/llm-providers/{}/relogin", f.connection),
        format!("/v1/mcp-servers/{}/oauth/authorize", f.oauth_server),
    ]
}

#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn authorization_requires_an_admin_of_the_owning_tenant(pool: PgPool) {
    let f = fixture(pool.clone()).await;
    let host = "127.0.0.1:8888";
    for path in paths(&f) {
        let (status, body) = post(&f.state, &path, None, host).await;
        assert_eq!(status, 401, "{path}: {body}");
        let (status, body) = post(&f.state, &path, Some(MEMBER_TOKEN), host).await;
        assert_eq!(status, 403, "{path}: {body}");
    }
    // Another tenant's admin cannot name Alice's objects.
    for path in &paths(&f)[1..] {
        let (status, body) = post(&f.state, path, Some(common::BOB_TOKEN), host).await;
        assert_eq!(status, 404, "{path}: {body}");
    }
    assert_eq!(pending(&pool).await, 0);
    for path in paths(&f) {
        let (status, body) = post(&f.state, &path, Some(common::ALICE_TOKEN), host).await;
        assert_eq!(status, 200, "{path}: {body}");
    }
    let tenants: Vec<(Uuid, Uuid)> = sqlx::query_as(
        "SELECT tenant_id, user_id FROM llm_oauth_auth_requests \
         UNION ALL SELECT tenant_id, user_id FROM mcp_oauth_auth_requests",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(tenants, vec![(f.alice.tenant_id, f.alice.user_id); 3]);
    assert_ne!(f.alice.tenant_id, f.bob.tenant_id);
}

#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn authorization_refusals_and_callback_origin(pool: PgPool) {
    let mut f = fixture(pool.clone()).await;
    let alice = Some(common::ALICE_TOKEN);
    let host = "localhost:8888";
    for (path, expected) in [
        ("/v1/llm-providers/bedrock/authorize".to_owned(), 422),
        ("/v1/llm-providers/nope/authorize".to_owned(), 404),
        (format!("/v1/llm-providers/{}/relogin", Uuid::new_v4()), 404),
        (
            format!("/v1/mcp-servers/{}/oauth/authorize", f.open_server),
            422,
        ),
    ] {
        let (status, body) = post(&f.state, &path, alice, host).await;
        assert_eq!(status, expected, "{path}: {body}");
        let problem: ProblemDetails = serde_json::from_str(&body).unwrap();
        assert_eq!(problem.status, expected);
    }

    // The callback lands where sign-in puts the session cookie, or on the
    // configured public origin whatever the request claims.
    let llm = "/v1/llm-providers/openrouter/authorize";
    let (_, body) = post(&f.state, llm, alice, host).await;
    assert!(
        body.contains("callback_url=http%3A%2F%2F127.0.0.1%3A8888%2Fauth%2Fllm%2Fopenrouter"),
        "{body}"
    );
    f.state.config.public_base_url = Some("https://factory.example.com".parse().unwrap());
    let mcp = format!("/v1/mcp-servers/{}/oauth/authorize", f.oauth_server);
    let (_, body) = post(&f.state, &mcp, alice, "attacker.example").await;
    assert!(
        body.contains("redirect_uri=https%3A%2F%2Ffactory.example.com%2Fauth%2Fmcp%2Fcallback"),
        "{body}"
    );

    f.state.secret_sealer = None;
    f.state.mcp_oauth = None;
    for path in paths(&f) {
        let (status, body) = post(&f.state, &path, alice, host).await;
        assert_eq!(status, 503, "{path}: {body}");
    }
}

#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn typed_client_starts_every_flow(pool: PgPool) {
    let f = fixture(pool).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let router = build_router(f.state.clone());
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let client = FactoryClient::new(&base, SecretString::from(common::ALICE_TOKEN)).unwrap();

    let connect = client.authorize_llm_provider("openrouter").await.unwrap();
    assert!(connect.authorize_url.starts_with("https://openrouter.ai/"));
    let relogin = client.relogin_llm_provider(f.connection).await.unwrap();
    assert!(relogin.authorize_url.starts_with("https://openrouter.ai/"));
    let mcp = client.authorize_mcp_server(f.oauth_server).await.unwrap();
    assert!(mcp.authorize_url.starts_with("https://auth.example/"));
    // A kind cannot steer the request to another path.
    assert!(client.authorize_llm_provider("../runs").await.is_err());
}
