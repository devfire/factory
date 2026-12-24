use chrono::{Duration, TimeZone, Utc};
use factory_core::error::StoreError;
use factory_core::identity::{
    AuthContext, DevicePoll, ExternalIdentity, GroupSync, IdentityStore, NewAuthRequest,
    NewDeviceCode, NewSession, SessionKind, TenantRole,
};
use factory_core::ids::IdempotencyKey;
use factory_core::ids::Sha256Hex;
use factory_core::model::CreateWorkflowRequest;
use factory_core::ports::{RunWorkerStore, WorkflowStore};
use factory_store_pg::PgStore;
use secrecy::{ExposeSecret, SecretString};
use sqlx::PgPool;

fn now() -> chrono::DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 17, 12, 0, 0).unwrap()
}

fn identity(subject: &str, login: &str) -> ExternalIdentity {
    ExternalIdentity {
        subject: subject.to_owned(),
        login: login.to_owned(),
        email: None,
    }
}

#[sqlx::test(migrations = "./migrations")]
async fn pg_identity_sync_session_and_grant(pool: PgPool) {
    let store = PgStore::new(pool);
    let now = now();

    let orgs = vec![GroupSync {
        external_group_id: "999".to_owned(),
        name: "acme".to_owned(),
        role: TenantRole::Admin,
    }];
    let outcome = store
        .sync_login("github", &identity("42", "alice"), &orgs, now)
        .await
        .unwrap();
    assert!(
        outcome
            .memberships
            .iter()
            .any(|m| m.role == TenantRole::Owner && m.slug == "github-user-42")
    );
    assert!(
        outcome
            .memberships
            .iter()
            .any(|m| m.role == TenantRole::Admin && m.slug == "github-org-999")
    );

    // Re-login after leaving the org: stale group membership removed (IdP is truth).
    let outcome2 = store
        .sync_login("github", &identity("42", "alice"), &[], now)
        .await
        .unwrap();
    assert_eq!(outcome2.user_id, outcome.user_id);
    assert!(
        !outcome2
            .memberships
            .iter()
            .any(|m| m.slug == "github-org-999")
    );

    // A manual grant keeps its role and sessions whatever the provider reports (#197).
    store
        .grant_tenant_access("github-org-999", "github", "42", TenantRole::Owner, now)
        .await
        .unwrap();
    let org = store
        .list_user_tenants(outcome.user_id)
        .await
        .unwrap()
        .into_iter()
        .find(|m| m.slug == "github-org-999")
        .unwrap();
    let org_token = Sha256Hex::digest_bytes(b"org-token");
    store
        .create_session(&NewSession {
            token_sha256: org_token.clone(),
            user_id: outcome.user_id,
            tenant_id: org.tenant_id,
            kind: SessionKind::Cli,
            expires_at: now + Duration::hours(12),
            created_at: now,
        })
        .await
        .unwrap();
    for reported in [orgs.as_slice(), &[]] {
        store
            .sync_login("github", &identity("42", "alice"), reported, now)
            .await
            .unwrap();
        let session = store.resolve_session(&org_token, now).await.unwrap();
        assert_eq!(session.unwrap().role, TenantRole::Owner);
    }

    // Offline grant before login reuses the same user at first sync.
    let granted = store
        .grant_tenant_access("legacy", "github", "777", TenantRole::Owner, now)
        .await
        .unwrap();
    assert!(matches!(
        store
            .grant_tenant_access("no-such-tenant", "github", "777", TenantRole::Owner, now)
            .await,
        Err(StoreError::TenantNotFound(tenant)) if tenant == "no-such-tenant"
    ));
    let synced = store
        .sync_login("github", &identity("777", "carol"), &[], now)
        .await
        .unwrap();
    assert_eq!(synced.user_id, granted);
    assert!(
        synced
            .memberships
            .iter()
            .any(|m| m.slug == "legacy" && m.role == TenantRole::Owner)
    );

    // Session lifecycle: resolve, expiry boundary, revoke.
    let token_hash = Sha256Hex::digest_bytes(b"cli-token-1");
    store
        .create_session(&NewSession {
            token_sha256: token_hash.clone(),
            user_id: outcome.user_id,
            tenant_id: outcome.personal_tenant_id,
            kind: SessionKind::Cli,
            expires_at: now + Duration::hours(12),
            created_at: now,
        })
        .await
        .unwrap();
    let resolved = store
        .resolve_session(&token_hash, now)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(resolved.login, "alice");
    assert_eq!(resolved.kind, SessionKind::Cli);
    assert!(
        store
            .resolve_session(&token_hash, now + Duration::hours(12))
            .await
            .unwrap()
            .is_none()
    );
    // Rotation caps the requested expiry at the old session's (#188).
    let later = now + Duration::hours(11);
    let rotated_hash = Sha256Hex::digest_bytes(b"cli-token-2");
    store
        .rotate_session(
            &token_hash,
            &NewSession {
                token_sha256: rotated_hash.clone(),
                user_id: outcome.user_id,
                tenant_id: outcome.personal_tenant_id,
                kind: SessionKind::Cli,
                expires_at: later + Duration::hours(12),
                created_at: later,
            },
            later,
        )
        .await
        .unwrap();
    let rotated = store
        .resolve_session(&rotated_hash, later)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rotated.expires_at, now + Duration::hours(12));
    assert!(
        store
            .resolve_session(&token_hash, later)
            .await
            .unwrap()
            .is_none()
    );

    store.revoke_session(&rotated_hash, now).await.unwrap();
    assert!(
        store
            .resolve_session(&rotated_hash, now)
            .await
            .unwrap()
            .is_none()
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn pg_oauth_transients_single_use_and_device_poll(pool: PgPool) {
    let store = PgStore::new(pool);
    let now = now();
    let outcome = store
        .sync_login("github", &identity("42", "alice"), &[], now)
        .await
        .unwrap();

    // Auth request: consume is single-use.
    let state_hash = Sha256Hex::digest_bytes(b"state-1");
    store
        .create_auth_request(&NewAuthRequest {
            state_sha256: state_hash.clone(),
            code_verifier: SecretString::from("verifier-1"),
            next: "/ui".to_owned(),
            expires_at: now + Duration::minutes(10),
            created_at: now,
        })
        .await
        .unwrap();
    let consumed = store
        .consume_auth_request(&state_hash, now)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(consumed.code_verifier.expose_secret(), "verifier-1");
    assert!(
        store
            .consume_auth_request(&state_hash, now)
            .await
            .unwrap()
            .is_none()
    );

    // Device code: pending -> authorize -> authorized (session minted) -> consumed.
    let device_hash = Sha256Hex::digest_bytes(b"device-1");
    store
        .create_device_code(&NewDeviceCode {
            device_code_sha256: device_hash.clone(),
            user_code: "ABCD2345".to_owned(),
            expires_at: now + Duration::minutes(10),
            created_at: now,
            next_poll_at: now,
            interval_secs: 5,
        })
        .await
        .unwrap();
    let candidate = NewSession {
        token_sha256: Sha256Hex::digest_bytes(b"minted-cli-token"),
        user_id: uuid::Uuid::nil(),
        tenant_id: uuid::Uuid::nil(),
        kind: SessionKind::Cli,
        expires_at: now + Duration::hours(12),
        created_at: now,
    };
    assert_eq!(
        store
            .poll_device_code(&device_hash, &candidate, now)
            .await
            .unwrap(),
        DevicePoll::Pending
    );
    // Immediate re-poll is too early: slow_down with doubled interval.
    assert!(matches!(
        store
            .poll_device_code(&device_hash, &candidate, now)
            .await
            .unwrap(),
        DevicePoll::SlowDown { .. }
    ));
    assert!(
        store
            .authorize_device_code("ABCD2345", outcome.user_id, outcome.personal_tenant_id, now)
            .await
            .unwrap()
    );
    assert_eq!(
        store
            .poll_device_code(&device_hash, &candidate, now)
            .await
            .unwrap(),
        DevicePoll::Authorized
    );
    // Repeat poll distinguishes consumed from unknown.
    assert_eq!(
        store
            .poll_device_code(&device_hash, &candidate, now)
            .await
            .unwrap(),
        DevicePoll::Consumed
    );
    assert_eq!(
        store
            .poll_device_code(&Sha256Hex::digest_bytes(b"nope"), &candidate, now)
            .await
            .unwrap(),
        DevicePoll::Unknown
    );
    // The minted session resolves for the approving user.
    let resolved = store
        .resolve_session(&candidate.token_sha256, now)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(resolved.user_id, outcome.user_id);
    assert_eq!(resolved.kind, SessionKind::Cli);

    // Duplicate user_code conflicts.
    assert!(
        store
            .create_device_code(&NewDeviceCode {
                device_code_sha256: Sha256Hex::digest_bytes(b"device-2"),
                user_code: "ABCD2345".to_owned(),
                expires_at: now + Duration::minutes(10),
                created_at: now,
                next_poll_at: now,
                interval_secs: 5,
            })
            .await
            .is_err()
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn pg_sweep_prunes_expired_sessions_bounded(pool: PgPool) {
    let store = PgStore::new(pool);
    let now = now();
    let outcome = store
        .sync_login("github", &identity("42", "alice"), &[], now)
        .await
        .unwrap();
    for (idx, offset_secs) in [(0, -120_i64), (1, -60), (2, 3600)] {
        store
            .create_session(&NewSession {
                token_sha256: Sha256Hex::digest_bytes(format!("tok-{idx}").as_bytes()),
                user_id: outcome.user_id,
                tenant_id: outcome.personal_tenant_id,
                kind: SessionKind::Cli,
                expires_at: now + Duration::seconds(offset_secs),
                created_at: now - Duration::hours(1),
            })
            .await
            .unwrap();
    }
    let report_1 = store.sweep_maintenance(now, 1).await.unwrap();
    assert_eq!(report_1.expired_sessions, 1);
    let report_2 = store.sweep_maintenance(now, 10).await.unwrap();
    assert_eq!(report_2.expired_sessions, 1);
    assert!(
        store
            .resolve_session(&Sha256Hex::digest_bytes(b"tok-2"), now)
            .await
            .unwrap()
            .is_some()
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn pg_phase3_audit_revoke_and_workflow_admin_gate(pool: PgPool) {
    let store = PgStore::new(pool);
    let now = now();
    let grp = |role| {
        vec![GroupSync {
            external_group_id: "999".to_owned(),
            name: "acme".to_owned(),
            role,
        }]
    };
    let alice = store
        .sync_login(
            "github",
            &identity("42", "alice"),
            &grp(TenantRole::Admin),
            now,
        )
        .await
        .unwrap();
    let bob = store
        .sync_login(
            "github",
            &identity("43", "bob"),
            &grp(TenantRole::Member),
            now,
        )
        .await
        .unwrap();
    let org = alice
        .memberships
        .iter()
        .find(|m| m.slug == "github-org-999")
        .unwrap();
    let admin = AuthContext {
        user_id: alice.user_id,
        tenant_id: org.tenant_id,
        tenant_slug: org.slug.clone(),
        role: TenantRole::Admin,
        login: "alice".to_owned(),
    };
    let member = AuthContext {
        user_id: bob.user_id,
        tenant_id: org.tenant_id,
        tenant_slug: org.slug.clone(),
        role: TenantRole::Member,
        login: "bob".to_owned(),
    };
    // Login sync audited bob's grant in the org tenant.
    let audit = store.list_membership_audit(&admin, 50).await.unwrap();
    assert!(audit.iter().any(|e| e.target_user_id == bob.user_id
        && e.event_type == "membership_granted"
        && e.role == Some(TenantRole::Member)));
    assert!(matches!(
        store.list_membership_audit(&member, 50).await.unwrap_err(),
        StoreError::Forbidden { .. }
    ));
    // Member cannot create workflows; admin can.
    let yaml = include_str!("../../../examples/walking-skeleton.yaml").to_owned();
    let req = CreateWorkflowRequest {
        name: "demo".to_owned(),
        description: String::new(),
        workflow_sha256: Sha256Hex::digest_bytes(yaml.as_bytes()),
        workflow_yaml: yaml,
        layout: None,
    };
    assert!(matches!(
        store
            .create_workflow_idempotent(&member, &IdempotencyKey::parse("m1").unwrap(), &req, now)
            .await
            .unwrap_err(),
        StoreError::Forbidden { .. }
    ));
    store
        .create_workflow_idempotent(&admin, &IdempotencyKey::parse("a1").unwrap(), &req, now)
        .await
        .unwrap();
    // Admin revokes bob's sessions (re-sync lever); member/self may not.
    let hash = Sha256Hex::digest_bytes(b"bob-cli");
    store
        .create_session(&NewSession {
            token_sha256: hash.clone(),
            user_id: bob.user_id,
            tenant_id: org.tenant_id,
            kind: SessionKind::Cli,
            expires_at: now + Duration::hours(1),
            created_at: now,
        })
        .await
        .unwrap();
    assert!(matches!(
        store
            .revoke_user_sessions(&member, alice.user_id, now)
            .await
            .unwrap_err(),
        StoreError::Forbidden { .. }
    ));
    assert!(matches!(
        store
            .revoke_user_sessions(&admin, alice.user_id, now)
            .await
            .unwrap_err(),
        StoreError::Forbidden { .. }
    ));
    assert_eq!(
        store
            .revoke_user_sessions(&admin, bob.user_id, now)
            .await
            .unwrap(),
        1
    );
    assert!(store.resolve_session(&hash, now).await.unwrap().is_none());
    let audit = store.list_membership_audit(&admin, 50).await.unwrap();
    assert!(
        audit
            .iter()
            .any(|e| e.event_type == "sessions_revoked" && e.actor_user_id == Some(alice.user_id))
    );
    // Re-login with no orgs audits the removal exactly once.
    store
        .sync_login("github", &identity("43", "bob"), &[], now)
        .await
        .unwrap();
    let audit = store.list_membership_audit(&admin, 50).await.unwrap();
    assert_eq!(
        audit
            .iter()
            .filter(|e| e.event_type == "membership_removed" && e.target_user_id == bob.user_id)
            .count(),
        1
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn pg_local_password_change_revokes_previous_access(pool: PgPool) {
    let store = PgStore::new(pool);
    let now = now();
    let user = store
        .upsert_local_user("admin", "old-hash", now)
        .await
        .unwrap();
    let session = |token: &[u8]| NewSession {
        token_sha256: Sha256Hex::digest_bytes(token),
        user_id: user.user_id,
        tenant_id: user.personal_tenant_id,
        kind: SessionKind::Cli,
        expires_at: now + Duration::hours(12),
        created_at: now,
    };
    let old = session(b"old-session");
    store.create_session(&old).await.unwrap();
    // Approved under the old password, but not redeemed yet.
    let device_hash = Sha256Hex::digest_bytes(b"device-code");
    store
        .create_device_code(&NewDeviceCode {
            device_code_sha256: device_hash.clone(),
            user_code: "ABCD2345".to_owned(),
            interval_secs: 5,
            next_poll_at: now,
            expires_at: now + Duration::minutes(10),
            created_at: now,
        })
        .await
        .unwrap();
    assert!(
        store
            .authorize_device_code("ABCD2345", user.user_id, user.personal_tenant_id, now)
            .await
            .unwrap()
    );

    store
        .upsert_local_user("admin", "new-hash", now)
        .await
        .unwrap();

    assert!(
        store
            .resolve_session(&old.token_sha256, now)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        store
            .poll_device_code(&device_hash, &session(b"device-session"), now)
            .await
            .unwrap(),
        DevicePoll::Unknown
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn pg_revoke_user_sessions_clears_pending_device_codes(pool: PgPool) {
    let store = PgStore::new(pool);
    let now = now();
    let grp = |role| {
        vec![GroupSync {
            external_group_id: "999".to_owned(),
            name: "acme".to_owned(),
            role,
        }]
    };
    let alice = store
        .sync_login(
            "github",
            &identity("42", "alice"),
            &grp(TenantRole::Admin),
            now,
        )
        .await
        .unwrap();
    let bob = store
        .sync_login(
            "github",
            &identity("43", "bob"),
            &grp(TenantRole::Member),
            now,
        )
        .await
        .unwrap();
    let org = alice
        .memberships
        .iter()
        .find(|m| m.slug == "github-org-999")
        .unwrap();
    let admin = AuthContext {
        user_id: alice.user_id,
        tenant_id: org.tenant_id,
        tenant_slug: org.slug.clone(),
        role: TenantRole::Admin,
        login: "alice".to_owned(),
    };
    let org_dev = Sha256Hex::digest_bytes(b"bob-org-device");
    let personal_dev = Sha256Hex::digest_bytes(b"bob-personal-device");
    for (hash, user_code, tenant_id) in [
        (&org_dev, "ORGA2345", org.tenant_id),
        (&personal_dev, "PERS2345", bob.personal_tenant_id),
    ] {
        store
            .create_device_code(&NewDeviceCode {
                device_code_sha256: hash.clone(),
                user_code: user_code.to_owned(),
                expires_at: now + Duration::minutes(10),
                created_at: now,
                next_poll_at: now,
                interval_secs: 5,
            })
            .await
            .unwrap();
        assert!(
            store
                .authorize_device_code(user_code, bob.user_id, tenant_id, now)
                .await
                .unwrap()
        );
    }

    // Even with zero live sessions in the org, revoking clears the pending org device code.
    assert_eq!(
        store
            .revoke_user_sessions(&admin, bob.user_id, now)
            .await
            .unwrap(),
        0
    );
    let cand = |tok: &[u8]| NewSession {
        token_sha256: Sha256Hex::digest_bytes(tok),
        user_id: uuid::Uuid::nil(),
        tenant_id: uuid::Uuid::nil(),
        kind: SessionKind::Cli,
        expires_at: now + Duration::hours(12),
        created_at: now,
    };
    assert_eq!(
        store
            .poll_device_code(&org_dev, &cand(b"org-minted"), now)
            .await
            .unwrap(),
        DevicePoll::Unknown
    );
    let personal_tok = cand(b"personal-minted");
    assert_eq!(
        store
            .poll_device_code(&personal_dev, &personal_tok, now)
            .await
            .unwrap(),
        DevicePoll::Authorized
    );
    let resolved = store
        .resolve_session(&personal_tok.token_sha256, now)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (resolved.user_id, resolved.tenant_id),
        (bob.user_id, bob.personal_tenant_id)
    );
}
