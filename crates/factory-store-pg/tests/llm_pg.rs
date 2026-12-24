#![allow(clippy::unwrap_used, clippy::expect_used)]

use chrono::{Duration, TimeZone, Utc};
use factory_core::error::StoreError;
use factory_core::identity::{AuthContext, ExternalIdentity, IdentityStore, TenantRole};
use factory_core::ids::{IdempotencyKey, Sha256Hex, WorkflowId};
use factory_core::llm_crypto::{SecretDecryptionRing, SecretEncryption, canonical_aad};
use factory_core::llm_provider::{
    LlmProviderKind, LlmProviderStore, NewLlmAuthRequest, NewLlmProviderConnection, ReloginSecret,
};
use factory_core::model::{CreateRunRequest, CreateWorkflowRequest, RunLimits, RunWorkflowSource};
use factory_core::ports::{RunControlStore, WorkflowStore};
use factory_store_pg::PgStore;
use secrecy::ExposeSecret as _;
use sqlx::PgPool;
use uuid::Uuid;

fn now() -> chrono::DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 17, 12, 0, 0).unwrap()
}

async fn seed_owner(store: &PgStore, subject: &str, login: &str) -> AuthContext {
    let outcome = store
        .sync_login(
            "github",
            &ExternalIdentity {
                subject: subject.to_owned(),
                login: login.to_owned(),
                email: None,
            },
            &[],
            now(),
        )
        .await
        .unwrap();
    AuthContext {
        user_id: outcome.user_id,
        tenant_id: outcome.personal_tenant_id,
        tenant_slug: format!("github-user-{subject}"),
        role: TenantRole::Owner,
        login: login.to_owned(),
    }
}

fn new_conn(id: Uuid) -> NewLlmProviderConnection {
    NewLlmProviderConnection {
        id,
        kind: LlmProviderKind::openrouter(),
        display_name: "OpenRouter".to_owned(),
        key_label: Some("factory-test".to_owned()),
        account_label: None,
        config_json: serde_json::json!({}),
        secret_encrypted: Some(b"ciphertext".to_vec()),
        key_id: Some("v1".to_owned()),
        provider_expires_at: None,
    }
}

async fn seed_workflow(store: &PgStore, auth: &AuthContext, key: &str) -> Uuid {
    let outcome = store
        .create_workflow_idempotent(
            auth,
            &IdempotencyKey::parse(key).unwrap(),
            &CreateWorkflowRequest {
                name: format!("wf-{key}"),
                description: String::new(),
                workflow_yaml:
                    "version: \"1\"\nname: x\nstart_at: Done\nstates:\n  Done:\n    type: succeed\n"
                        .to_owned(),
                workflow_sha256: Sha256Hex::digest_bytes(b"wf"),
                layout: None,
            },
            now(),
        )
        .await
        .unwrap()
        .into_inner();
    outcome.workflow.id.as_uuid()
}

#[sqlx::test(migrations = "./migrations")]
async fn pg_llm_connections_bindings_and_cascade(pool: PgPool) {
    let store = PgStore::new(pool.clone());
    let alice = seed_owner(&store, "111", "alice").await;
    let bob = seed_owner(&store, "222", "bob").await;

    let conn_id = Uuid::new_v4();
    let conn = store
        .insert_connection(&alice, &new_conn(conn_id), now())
        .await
        .unwrap();
    assert_eq!(conn.created_by_user_id, Some(alice.user_id));
    assert_eq!(conn.connected_by_user_id, Some(alice.user_id));
    assert_eq!(conn.spent_micros_usd, 0);

    // Cross-tenant: bob cannot see or bind alice's connection.
    assert!(store.get_connection(&bob, conn_id).await.unwrap().is_none());
    let wf = seed_workflow(&store, &alice, "llm-wf-1").await;
    assert!(matches!(
        store
            .bind_workflow_llm_provider(&bob, wf, conn_id, now())
            .await
            .unwrap_err(),
        StoreError::WorkflowNotFound(_) | StoreError::LlmProviderNotFound(_)
    ));

    // Bind, idempotent re-bind, and same-kind supersede (DB UNIQUE still enforces <= 1/kind).
    let binding = store
        .bind_workflow_llm_provider(&alice, wf, conn_id, now())
        .await
        .unwrap();
    assert_eq!(binding.kind.as_str(), "openrouter");
    let audit_before_rebind: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM llm_provider_audit_events WHERE tenant_id = $1 AND action = 'bound'",
    )
    .bind(alice.tenant_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    let rebind = store
        .bind_workflow_llm_provider(&alice, wf, conn_id, now())
        .await
        .unwrap();
    assert_eq!(rebind.llm_provider_id, conn_id);
    let audit_after_rebind: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM llm_provider_audit_events WHERE tenant_id = $1 AND action = 'bound'",
    )
    .bind(alice.tenant_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        audit_after_rebind, audit_before_rebind,
        "re-binding the same connection is an idempotent no-op"
    );

    let second = Uuid::new_v4();
    store
        .insert_connection(&alice, &new_conn(second), now())
        .await
        .unwrap();
    let replaced = store
        .bind_workflow_llm_provider(&alice, wf, second, now())
        .await
        .unwrap();
    assert_eq!(replaced.llm_provider_id, second);
    let bindings = store.list_workflow_bindings(&alice, wf).await.unwrap();
    assert_eq!(bindings.len(), 1);
    assert_eq!(bindings[0].llm_provider_id, second);
    let unbound_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM llm_provider_audit_events \
         WHERE tenant_id = $1 AND llm_provider_id = $2 AND action = 'unbound'",
    )
    .bind(alice.tenant_id)
    .bind(conn_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        unbound_count, 1,
        "superseding must audit-log unbound for old id"
    );

    // Direct SQL: second same-kind binding is still rejected by the UNIQUE.
    let dup = sqlx::query(
        "INSERT INTO workflow_llm_providers (tenant_id, workflow_id, llm_provider_id, kind, created_at) \
         VALUES ($1,$2,$3,'openrouter',$4)",
    )
    .bind(alice.tenant_id)
    .bind(wf)
    .bind(conn_id)
    .bind(now())
    .execute(&pool)
    .await;
    assert!(dup.is_err(), "DB must reject second same-kind binding");

    // Switch back to conn_id so the saved-run snapshot assertions below start from conn_id.
    store
        .bind_workflow_llm_provider(&alice, wf, conn_id, now())
        .await
        .unwrap();

    // Inline run attachment inside run creation.
    let run = store
        .create_run_idempotent(
            &alice,
            &IdempotencyKey::parse("llm-run-1").unwrap(),
            &CreateRunRequest {
                workflow: RunWorkflowSource::Inline {
                    workflow_name: "inline".to_owned(),
                    workflow_yaml: "version: \"1\"\nname: inline\nstart_at: Done\nstates:\n  Done:\n    type: succeed\n".to_owned(),
                },
                target: factory_core::model::RunTarget::Url("https://github.com/org/repo.git".to_owned()),
                base_commit_sha: factory_core::ids::CommitSha::parse("0123456789abcdef0123456789abcdef01234567").unwrap(),
                prompt: "p".to_owned(),
                verify_command: vec![],
                limits: RunLimits::default(),
                llm_provider_ids: vec![conn_id],
                mcp_server_ids: vec![],
            },
            now(),
        )
        .await
        .unwrap()
        .into_inner();
    let attached = store
        .list_run_llm_providers(&alice, run.id.as_uuid())
        .await
        .unwrap();
    assert_eq!(attached.len(), 1);
    assert_eq!(attached[0].id, conn_id);

    // Saved-workflow run creation snapshots bindings: rebinding the
    // workflow afterwards must not change what the run bills.
    let saved_run = store
        .create_run_idempotent(
            &alice,
            &IdempotencyKey::parse("llm-saved-run-1").unwrap(),
            &CreateRunRequest {
                workflow: RunWorkflowSource::Saved {
                    workflow_id: WorkflowId::from_uuid(wf),
                    revision: None,
                },
                target: factory_core::model::RunTarget::Url(
                    "https://github.com/org/repo.git".to_owned(),
                ),
                base_commit_sha: factory_core::ids::CommitSha::parse(
                    "0123456789abcdef0123456789abcdef01234567",
                )
                .unwrap(),
                prompt: "p".to_owned(),
                verify_command: vec![],
                limits: RunLimits::default(),
                llm_provider_ids: vec![],
                mcp_server_ids: vec![],
            },
            now(),
        )
        .await
        .unwrap()
        .into_inner();
    store
        .bind_workflow_llm_provider(&alice, wf, second, now())
        .await
        .unwrap();
    let loaded = store
        .load_execution_connections(alice.tenant_id, Some(wf), saved_run.id.as_uuid())
        .await
        .unwrap();
    assert_eq!(loaded.len(), 1);
    assert_eq!(
        loaded[0].id, conn_id,
        "run snapshot must win over live binding"
    );
    // Restore the original binding for the cascade assertions below.
    store
        .bind_workflow_llm_provider(&alice, wf, conn_id, now())
        .await
        .unwrap();

    // Foreign ids 404 at validation; duplicate kinds conflict.
    assert!(matches!(
        store
            .validate_run_llm_providers(&bob, &[conn_id])
            .await
            .unwrap_err(),
        StoreError::LlmProviderNotFound(_)
    ));
    assert!(matches!(
        store
            .validate_run_llm_providers(&alice, &[conn_id, second])
            .await
            .unwrap_err(),
        StoreError::LlmProviderConflict { .. }
    ));

    // Disconnect cascades bindings + run attachments (fail-closed free).
    assert!(
        store
            .delete_connection(&alice, conn_id, now())
            .await
            .unwrap()
    );
    assert_eq!(
        store.list_workflow_bindings(&alice, wf).await.unwrap(),
        Vec::new()
    );
    assert_eq!(
        store
            .list_run_llm_providers(&alice, run.id.as_uuid())
            .await
            .unwrap(),
        Vec::new()
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn pg_snapshotted_run_never_falls_back_to_live_bindings(pool: PgPool) {
    // Issue #83: a run created with no bindings is snapshotted (empty);
    // binding a provider to its workflow afterwards must not switch the
    // in-flight run's billing to that provider.
    let store = PgStore::new(pool.clone());
    let alice = seed_owner(&store, "111", "alice").await;
    let wf = seed_workflow(&store, &alice, "llm-snap-wf").await;
    let conn_id = Uuid::new_v4();
    store
        .insert_connection(&alice, &new_conn(conn_id), now())
        .await
        .unwrap();

    let run = store
        .create_run_idempotent(
            &alice,
            &IdempotencyKey::parse("llm-snap-run-1").unwrap(),
            &CreateRunRequest {
                workflow: RunWorkflowSource::Saved {
                    workflow_id: WorkflowId::from_uuid(wf),
                    revision: None,
                },
                target: factory_core::model::RunTarget::Url(
                    "https://github.com/org/repo.git".to_owned(),
                ),
                base_commit_sha: factory_core::ids::CommitSha::parse(
                    "0123456789abcdef0123456789abcdef01234567",
                )
                .unwrap(),
                prompt: "p".to_owned(),
                verify_command: vec![],
                limits: RunLimits::default(),
                llm_provider_ids: vec![],
                mcp_server_ids: vec![],
            },
            now(),
        )
        .await
        .unwrap()
        .into_inner();
    // Bind after run creation: the snapshotted run must not pick it up.
    store
        .bind_workflow_llm_provider(&alice, wf, conn_id, now())
        .await
        .unwrap();
    let loaded = store
        .load_execution_connections(alice.tenant_id, Some(wf), run.id.as_uuid())
        .await
        .unwrap();
    assert!(
        loaded.is_empty(),
        "snapshotted run with no bindings must not fall back to live bindings"
    );
    // Legacy runs (flag cleared) still fall back, proving the flag is
    // what gates the fallback.
    sqlx::query(
        "UPDATE workflow_runs SET llm_providers_snapshotted = false \
         WHERE tenant_id = $1 AND id = $2",
    )
    .bind(alice.tenant_id)
    .bind(run.id.as_uuid())
    .execute(&pool)
    .await
    .unwrap();
    let loaded = store
        .load_execution_connections(alice.tenant_id, Some(wf), run.id.as_uuid())
        .await
        .unwrap();
    assert_eq!(loaded.len(), 1);
    assert_eq!(loaded[0].id, conn_id);
}

#[sqlx::test(migrations = "./migrations")]
async fn pg_llm_schema_tightenings(pool: PgPool) {
    let store = PgStore::new(pool.clone());
    let alice = seed_owner(&store, "111", "alice").await;

    // CHECK ((secret_encrypted IS NULL) = (key_id IS NULL)) both directions.
    let bad1 = sqlx::query(
        "INSERT INTO llm_providers (id, tenant_id, kind, display_name, secret_encrypted, created_at, updated_at) \
         VALUES ($1,$2,'openrouter','x','\\x01',$3,$3)",
    )
    .bind(Uuid::new_v4())
    .bind(alice.tenant_id)
    .bind(now())
    .execute(&pool)
    .await;
    assert!(bad1.is_err(), "ciphertext without key_id must be rejected");
    let bad2 = sqlx::query(
        "INSERT INTO llm_providers (id, tenant_id, kind, display_name, key_id, created_at, updated_at) \
         VALUES ($1,$2,'openrouter','x','v1',$3,$3)",
    )
    .bind(Uuid::new_v4())
    .bind(alice.tenant_id)
    .bind(now())
    .execute(&pool)
    .await;
    assert!(bad2.is_err(), "key_id without ciphertext must be rejected");

    // Relogin composite FK: another tenant's connection is rejected, the
    // initial-connect NULL form succeeds (MATCH SIMPLE).
    let bob = seed_owner(&store, "222", "bob").await;
    let bob_conn = Uuid::new_v4();
    store
        .insert_connection(&bob, &new_conn(bob_conn), now())
        .await
        .unwrap();
    let cross = sqlx::query(
        "INSERT INTO llm_oauth_auth_requests \
         (state_sha256, code_verifier, provider_kind, tenant_id, user_id, relogin_provider_id, next, expires_at, created_at) \
         VALUES ('s-cross','v','openrouter',$1,$2,$3,'/ui',$4,$4)",
    )
    .bind(alice.tenant_id)
    .bind(alice.user_id)
    .bind(bob_conn)
    .bind(now() + Duration::minutes(10))
    .execute(&pool)
    .await;
    assert!(cross.is_err(), "cross-tenant relogin FK must be rejected");
    let initial = sqlx::query(
        "INSERT INTO llm_oauth_auth_requests \
         (state_sha256, code_verifier, provider_kind, tenant_id, user_id, relogin_provider_id, next, expires_at, created_at) \
         VALUES ('s-init','v','openrouter',$1,$2,NULL,'/ui',$3,$3)",
    )
    .bind(alice.tenant_id)
    .bind(alice.user_id)
    .bind(now() + Duration::minutes(10))
    .execute(&pool)
    .await;
    assert!(
        initial.is_ok(),
        "initial-connect NULL relogin form must succeed"
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn pg_llm_consume_reverifies_admin_and_relogin_preserves_spent(pool: PgPool) {
    let store = PgStore::new(pool.clone());
    let alice = seed_owner(&store, "111", "alice").await;
    let state = Sha256Hex::digest_bytes(b"llm-state-1");
    store
        .create_llm_auth_request(&NewLlmAuthRequest {
            state_sha256: state.clone(),
            code_verifier: secrecy::SecretString::from("verifier"),
            provider_kind: LlmProviderKind::openrouter(),
            tenant_id: alice.tenant_id,
            user_id: alice.user_id,
            relogin_provider_id: None,
            key_label: Some("factory-test".to_owned()),
            next: "/ui".to_owned(),
            expires_at: now() + Duration::minutes(10),
            created_at: now(),
        })
        .await
        .unwrap();
    // Demoted to member before callback: consume fails closed AND burns
    // the row (replay also fails).
    sqlx::query(
        "UPDATE tenant_memberships SET role = 'member' WHERE tenant_id = $1 AND user_id = $2",
    )
    .bind(alice.tenant_id)
    .bind(alice.user_id)
    .execute(&pool)
    .await
    .unwrap();
    assert!(
        store
            .consume_llm_auth_request(&alice, &state, now())
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .consume_llm_auth_request(&alice, &state, now())
            .await
            .unwrap()
            .is_none()
    );

    // Relogin preserves spent + created_by, moves connected_by.
    sqlx::query(
        "UPDATE tenant_memberships SET role = 'owner' WHERE tenant_id = $1 AND user_id = $2",
    )
    .bind(alice.tenant_id)
    .bind(alice.user_id)
    .execute(&pool)
    .await
    .unwrap();
    let bob = seed_owner(&store, "222", "bob").await;
    sqlx::query(
        "INSERT INTO tenant_memberships (tenant_id, user_id, role, synced_at) VALUES ($1,$2,'admin',$3)",
    )
    .bind(alice.tenant_id)
    .bind(bob.user_id)
    .bind(now())
    .execute(&pool)
    .await
    .unwrap();
    let bob_in_alice = AuthContext {
        user_id: bob.user_id,
        tenant_id: alice.tenant_id,
        tenant_slug: alice.tenant_slug.clone(),
        role: TenantRole::Admin,
        login: "bob".to_owned(),
    };
    let conn_id = Uuid::new_v4();
    store
        .insert_connection(&alice, &new_conn(conn_id), now())
        .await
        .unwrap();
    sqlx::query("UPDATE llm_providers SET spent_micros_usd = 500 WHERE id = $1")
        .bind(conn_id)
        .execute(&pool)
        .await
        .unwrap();
    let relogged = store
        .update_connection_secret(
            &bob_in_alice,
            conn_id,
            &ReloginSecret {
                secret_encrypted: Some(b"new-ciphertext".to_vec()),
                key_id: Some("v2".to_owned()),
                provider_expires_at: None,
                account_label: None,
            },
            now(),
        )
        .await
        .unwrap();
    assert_eq!(
        relogged.spent_micros_usd, 500,
        "relogin must not reset spent"
    );
    assert_eq!(relogged.created_by_user_id, Some(alice.user_id));
    assert_eq!(relogged.connected_by_user_id, Some(bob.user_id));
    assert_eq!(relogged.key_id.as_deref(), Some("v2"));
}

#[sqlx::test(migrations = "./migrations")]
async fn pg_llm_ciphertext_swap_fails_aad(pool: PgPool) {
    let store = PgStore::new(pool);
    let alice = seed_owner(&store, "111", "alice").await;
    let bob = seed_owner(&store, "222", "bob").await;
    let (public_key, private_key) = factory_core::llm_crypto::generate_keypair();
    let sealer = SecretEncryption::from_base64("v1", &public_key).unwrap();
    let mut ring = SecretDecryptionRing::new();
    ring.insert_base64("v1", private_key.expose_secret())
        .unwrap();

    let alice_conn = Uuid::new_v4();
    let aad = canonical_aad(alice.tenant_id, alice_conn, "openrouter", "v1");
    let sealed = sealer.seal(b"sk-or-alice", &aad).unwrap();
    let mut alice_new = new_conn(alice_conn);
    alice_new.secret_encrypted = Some(sealed.clone());
    let sealed_for_bob = sealed.clone();
    store
        .insert_connection(&alice, &alice_new, now())
        .await
        .unwrap();

    // Copy alice's ciphertext onto bob's row (DB tamper / SQL bug): the
    // worker-side open under bob's AAD must fail.
    let bob_conn = Uuid::new_v4();
    let mut bob_new = new_conn(bob_conn);
    bob_new.secret_encrypted = Some(sealed_for_bob);
    bob_new.key_id = Some("v1".to_owned());
    store
        .insert_connection(&bob, &bob_new, now())
        .await
        .unwrap();
    let bob_aad = canonical_aad(bob.tenant_id, bob_conn, "openrouter", "v1");
    assert!(
        ring.open("v1", &bob_new.secret_encrypted.unwrap(), &bob_aad)
            .is_err()
    );

    // Alice's own row opens fine.
    let opened = ring.open("v1", &sealed, &aad).unwrap();
    assert_eq!(opened.expose_secret(), b"sk-or-alice");
}

#[sqlx::test(migrations = "./migrations")]
async fn pg_llm_store_rejects_member_writes_and_oversized_lists(pool: PgPool) {
    let store = PgStore::new(pool);
    let alice = seed_owner(&store, "111", "alice").await;
    let conn_id = Uuid::new_v4();
    store
        .insert_connection(&alice, &new_conn(conn_id), now())
        .await
        .unwrap();
    let wf = seed_workflow(&store, &alice, "llm-member-wf").await;

    // Same tenant/user, member role: every connection/binding write is
    // forbidden at the store layer (handlers check too, but the store is
    // the enforcement point for any other caller).
    let member = AuthContext {
        role: TenantRole::Member,
        ..alice.clone()
    };
    assert!(matches!(
        store
            .insert_connection(&member, &new_conn(Uuid::new_v4()), now())
            .await
            .unwrap_err(),
        StoreError::Forbidden { .. }
    ));
    assert!(matches!(
        store
            .patch_connection(
                &member,
                conn_id,
                &factory_core::llm_provider::LlmProviderPatch {
                    display_name: Some("nope".to_owned()),
                    ..Default::default()
                },
                now()
            )
            .await
            .unwrap_err(),
        StoreError::Forbidden { .. }
    ));
    assert!(matches!(
        store
            .delete_connection(&member, conn_id, now())
            .await
            .unwrap_err(),
        StoreError::Forbidden { .. }
    ));
    assert!(matches!(
        store
            .bind_workflow_llm_provider(&member, wf, conn_id, now())
            .await
            .unwrap_err(),
        StoreError::Forbidden { .. }
    ));
    assert!(matches!(
        store
            .replace_workflow_bindings(&member, wf, &[conn_id], now())
            .await
            .unwrap_err(),
        StoreError::Forbidden { .. }
    ));

    // Reads stay open to members, and oversized id lists are rejected.
    assert!(
        store
            .get_connection(&member, conn_id)
            .await
            .unwrap()
            .is_some()
    );
    let oversized = vec![Uuid::new_v4(); 65];
    assert!(
        store
            .replace_workflow_bindings(&alice, wf, &oversized, now())
            .await
            .is_err()
    );
    assert!(
        store
            .validate_run_llm_providers(&alice, &oversized)
            .await
            .is_err()
    );
}
