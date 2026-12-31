//! Trace export destinations and the public keys (#267): who may change them,
//! what they accept, and what receivers can read without a credential.

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

mod common;

use axum::http::Method;
use common::driver::{Call, world};
use factory_core::llm_crypto::{
    SecretDecryptionRing, SecretEncryption, canonical_trace_aad, generate_keypair,
};
use factory_core::trace::{TraceSigningKey, TraceSigningKeyStore};
use secrecy::ExposeSecret as _;
use serde_json::{Value, json};
use sqlx::PgPool;
use uuid::Uuid;

const ISSUER: &str = "https://factory.example.com";

async fn send(
    router: &axum::Router,
    method: Method,
    uri: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> (u16, Value) {
    let mut call = Call::new(method, uri, token.unwrap_or_default());
    call.token = token.map(str::to_owned);
    call.body = body.map(|body| body.to_string());
    call.send(router).await
}

#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn admins_manage_destinations_whose_endpoint_never_changes(pool: PgPool) {
    let w = world(pool, |_| {}).await;
    let admin = Some(w.admin.as_str());
    let body = json!({ "name": "collector", "endpoint": "https://otel.example.com:4318/" });

    let (status, _) = send(
        &w.router,
        Method::POST,
        "/v1/trace-destinations",
        Some(&w.member),
        Some(body.clone()),
    )
    .await;
    assert_eq!(status, 403);
    for endpoint in [
        "http://otel.example.com",
        "https://user:secret@otel.example.com",
        "https://otel.example.com/?key=secret",
    ] {
        let (status, refused) = send(
            &w.router,
            Method::POST,
            "/v1/trace-destinations",
            admin,
            Some(json!({ "name": "bad", "endpoint": endpoint })),
        )
        .await;
        assert_eq!(status, 422, "{endpoint}: {refused}");
    }

    let (status, created) = send(
        &w.router,
        Method::POST,
        "/v1/trace-destinations",
        admin,
        Some(body.clone()),
    )
    .await;
    assert_eq!(status, 201, "{created}");
    assert_eq!(created["issuer"], ISSUER);
    assert_eq!(created["capture_content"], false);
    let id = created["id"].as_str().unwrap();
    assert_eq!(
        created["audience"],
        format!("urn:factory:trace-destination:{id}")
    );
    let config = created["collector_config"].as_str().unwrap();
    assert!(config.contains(created["audience"].as_str().unwrap()));
    assert!(config.contains(&format!("{ISSUER}/.well-known/jwks.json")));

    let (status, _) = send(
        &w.router,
        Method::POST,
        "/v1/trace-destinations",
        admin,
        Some(body),
    )
    .await;
    assert_eq!(status, 409);

    let uri = format!("/v1/trace-destinations/{id}");
    let (status, _) = send(
        &w.router,
        Method::PATCH,
        &uri,
        admin,
        Some(json!({ "endpoint": "https://elsewhere.example.com" })),
    )
    .await;
    assert_eq!(status, 422);
    let (status, updated) = send(
        &w.router,
        Method::PATCH,
        &uri,
        admin,
        Some(json!({ "capture_content": true, "enabled": false })),
    )
    .await;
    assert_eq!(status, 200, "{updated}");
    assert_eq!(updated["capture_content"], true);
    assert_eq!(updated["enabled"], false);

    let (status, _) = send(&w.router, Method::DELETE, &uri, admin, None).await;
    assert_eq!(status, 204);
    let (status, _) = send(&w.router, Method::GET, &uri, admin, None).await;
    assert_eq!(status, 404);
}

#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn receivers_read_the_unexpired_keys_without_a_credential(pool: PgPool) {
    let w = world(pool, |_| {}).await;
    let store = common::pg_store(w.pool.clone());
    let now = common::fixed_now();
    let current = Uuid::new_v4();
    for (kid, expires_at) in [
        (current, now + chrono::Duration::minutes(75)),
        (Uuid::new_v4(), now - chrono::Duration::seconds(1)),
    ] {
        store
            .publish_signing_key(
                &TraceSigningKey {
                    kid,
                    public_key: vec![7; 32],
                },
                expires_at,
            )
            .await
            .unwrap();
    }

    let (status, keys) = send(&w.router, Method::GET, "/.well-known/jwks.json", None, None).await;
    assert_eq!(status, 200, "{keys}");
    let keys = keys["keys"].as_array().unwrap();
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0]["kid"], current.to_string());
    assert_eq!(keys[0]["crv"], "Ed25519");
    assert_eq!(keys[0]["use"], "sig");

    let (status, discovery) = send(
        &w.router,
        Method::GET,
        "/.well-known/openid-configuration",
        None,
        None,
    )
    .await;
    assert_eq!(status, 200, "{discovery}");
    assert_eq!(discovery["issuer"], ISSUER);
}

#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn without_an_issuer_nothing_can_be_exported_to(pool: PgPool) {
    let w = world(pool, |state| state.config.oidc_issuer = None).await;
    let (status, refused) = send(
        &w.router,
        Method::POST,
        "/v1/trace-destinations",
        Some(&w.admin),
        Some(json!({ "name": "collector", "endpoint": "https://otel.example.com" })),
    )
    .await;
    assert_eq!(status, 503, "{refused}");
    assert!(
        refused["detail"]
            .as_str()
            .unwrap()
            .contains("FACTORY_OIDC_ISSUER")
    );
    let (status, _) = send(
        &w.router,
        Method::GET,
        "/.well-known/openid-configuration",
        None,
        None,
    )
    .await;
    assert_eq!(status, 503);
}

#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn supplied_credentials_are_sealed_and_never_returned(pool: PgPool) {
    let (public_key, private_key) = generate_keypair();
    let sealer = SecretEncryption::from_base64("trace", &public_key).unwrap();
    let w = world(pool, |state| state.set_secret_sealer(Some(sealer))).await;
    let admin = Some(w.admin.as_str());
    let (status, created) = send(
        &w.router,
        Method::POST,
        "/v1/trace-destinations",
        admin,
        Some(json!({
            "name": "langfuse",
            "endpoint": "https://cloud.langfuse.com/api/public/otel",
            "auth": {
                "type": "basic",
                "username": "pk-lf-public",
                "password": "sk-lf-very-secret",
                "headers": { "x-langfuse-ingestion-version": "4" },
            },
        })),
    )
    .await;
    assert_eq!(status, 201, "{created}");
    assert_eq!(created["auth_type"], "basic");
    assert_eq!(
        created["header_names"],
        json!(["x-langfuse-ingestion-version", "authorization"])
    );
    for field in ["issuer", "audience", "collector_config"] {
        assert_eq!(created[field], Value::Null, "{field}");
    }
    let shown = created.to_string();
    assert!(!shown.contains("very-secret") && !shown.contains("pk-lf-public"));

    let id: Uuid = created["id"].as_str().unwrap().parse().unwrap();
    let stored = || async {
        sqlx::query_as::<_, (Uuid, String, Vec<u8>)>(
            "SELECT tenant_id, endpoint, credential FROM trace_destinations WHERE id = $1",
        )
        .bind(id)
        .fetch_one(&w.pool)
        .await
        .unwrap()
    };
    let (tenant, endpoint, ciphertext) = stored().await;
    let mut ring = SecretDecryptionRing::new();
    ring.insert_base64("trace", private_key.expose_secret())
        .unwrap();
    let aad = canonical_trace_aad(tenant, id, &endpoint, "trace");
    let opened = ring.open("trace", &ciphertext, &aad).unwrap();
    assert!(
        std::str::from_utf8(opened.expose_secret())
            .unwrap()
            .contains("authorization:Basic ")
    );

    let uri = format!("/v1/trace-destinations/{id}");
    let (status, refused) = send(
        &w.router,
        Method::PATCH,
        &uri,
        admin,
        Some(json!({ "auth": { "type": "headers", "headers": { "host": "very-secret" } } })),
    )
    .await;
    assert_eq!(status, 422, "{refused}");
    assert!(!refused.to_string().contains("very-secret"));
    assert_eq!(stored().await.2, ciphertext, "a refused change keeps it");

    let (status, updated) = send(
        &w.router,
        Method::PATCH,
        &uri,
        admin,
        Some(json!({ "auth": { "type": "signed_token" } })),
    )
    .await;
    assert_eq!(status, 200, "{updated}");
    assert_eq!(updated["auth_type"], "signed_token");
    assert_eq!(updated["issuer"], ISSUER);
    assert_eq!(updated["header_names"], json!([]));
}

#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn credentials_need_an_encryption_key_but_no_issuer(pool: PgPool) {
    let body = json!({
        "name": "vendor",
        "endpoint": "https://otel.example.com",
        "auth": { "type": "headers", "headers": { "x-api-key": "k" } },
    });
    let w = world(pool.clone(), |state| state.set_secret_sealer(None)).await;
    let (status, refused) = send(
        &w.router,
        Method::POST,
        "/v1/trace-destinations",
        Some(&w.admin),
        Some(body.clone()),
    )
    .await;
    assert_eq!(status, 503, "{refused}");
    assert!(
        refused["detail"]
            .as_str()
            .unwrap()
            .contains("FACTORY_SECRET_ENCRYPTION_PUBKEY")
    );

    let (public_key, _) = generate_keypair();
    let mut state = w.state.clone();
    state.set_secret_sealer(Some(
        SecretEncryption::from_base64("v1", &public_key).unwrap(),
    ));
    state.config.oidc_issuer = None;
    let (status, created) = send(
        &common::build_router(state),
        Method::POST,
        "/v1/trace-destinations",
        Some(&w.admin),
        Some(body),
    )
    .await;
    assert_eq!(status, 201, "{created}");
    assert_eq!(created["auth_type"], "headers");
}

#[sqlx::test(migrations = "../factory-store-pg/migrations")]
async fn workflows_name_existing_destinations_which_then_cannot_be_deleted(pool: PgPool) {
    let w = world(pool, |_| {}).await;
    let admin = Some(w.admin.as_str());
    let workflow = |name: &str| {
        let yaml = format!(
            "version: \"1\"\nname: routed\ntrace_destinations: [{name}]\nstart_at: Done\nstates:\n  Done:\n    type: succeed\n"
        );
        Some(json!({ "workflow_yaml": yaml }))
    };
    let (status, created) = send(
        &w.router,
        Method::POST,
        "/v1/trace-destinations",
        admin,
        Some(json!({ "name": "collector", "endpoint": "https://otel.example.com" })),
    )
    .await;
    assert_eq!(status, 201, "{created}");
    let uri = format!("/v1/trace-destinations/{}", created["id"].as_str().unwrap());

    let publish = |name: &str, key: &str| {
        let mut call = Call::new(Method::POST, "/v1/workflows", &w.admin);
        call.body = workflow(name).map(|body| body.to_string());
        call.headers = vec![("idempotency-key", key.to_owned())];
        call
    };
    let (status, refused) = publish("typo", "typo").send(&w.router).await;
    assert_eq!(status, 422, "{refused}");
    let (status, saved) = publish("collector", "ok").send(&w.router).await;
    assert_eq!(status, 201, "{saved}");

    let (status, refused) = send(&w.router, Method::DELETE, &uri, admin, None).await;
    assert_eq!(status, 409, "{refused}");
    assert!(refused["detail"].as_str().unwrap().contains("routed"));
    // A name is a slug, chosen once.
    let (status, refused) = send(
        &w.router,
        Method::PATCH,
        &uri,
        admin,
        Some(json!({ "name": "renamed" })),
    )
    .await;
    assert_eq!(status, 422, "{refused}");
    for name in ["Langfuse", "lang fuse", "-lead", ""] {
        let (status, refused) = send(
            &w.router,
            Method::POST,
            "/v1/trace-destinations",
            admin,
            Some(json!({ "name": name, "endpoint": "https://otel.example.com" })),
        )
        .await;
        assert_eq!(status, 422, "{name}: {refused}");
    }
}
