use chrono::{Duration, TimeZone, Utc};
use uuid::Uuid;

use super::InMemoryIdentityStore;
use crate::error::IdentityStoreError;
use crate::identity::{
    AuthContext, DevicePoll, ExternalIdentity, GroupSync, IdentityStore, NewDeviceCode, NewSession,
    SessionKind, TenantRole,
};
use crate::identity_admin::IdentityAdminStore;
use crate::ids::Sha256Hex;

#[tokio::test]
async fn authorized_device_code_cannot_be_reassigned() {
    let store = InMemoryIdentityStore::new();
    let now = Utc.with_ymd_and_hms(2026, 12, 23, 12, 0, 0).unwrap();
    store
        .create_device_code(&NewDeviceCode {
            device_code_sha256: Sha256Hex::digest_bytes(b"device"),
            user_code: "ABCD2345".to_owned(),
            expires_at: now + Duration::minutes(10),
            created_at: now,
            next_poll_at: now,
            interval_secs: 5,
        })
        .await
        .unwrap();
    let (first_user, first_tenant) = (Uuid::new_v4(), Uuid::new_v4());
    assert!(
        store
            .authorize_device_code(
                "ABCD2345",
                first_user,
                first_tenant,
                now + Duration::hours(12),
                now
            )
            .await
            .unwrap()
    );

    let reassigned = store
        .authorize_device_code(
            "ABCD2345",
            Uuid::new_v4(),
            Uuid::new_v4(),
            now + Duration::hours(12),
            now,
        )
        .await
        .unwrap();

    assert!(!reassigned);
    let info = store
        .get_device_code_by_user_code("ABCD2345")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(info.user_id, Some(first_user));
    assert_eq!(info.tenant_id, Some(first_tenant));
}

async fn seed_authorized_device(
    store: &InMemoryIdentityStore,
    tag: &[u8],
    user_code: &str,
    user_id: Uuid,
    tenant_id: Uuid,
    now: chrono::DateTime<Utc>,
) -> Sha256Hex {
    let hash = Sha256Hex::digest_bytes(tag);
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
            .authorize_device_code(
                user_code,
                user_id,
                tenant_id,
                now + Duration::hours(12),
                now
            )
            .await
            .unwrap()
    );
    hash
}

#[tokio::test]
async fn revoke_user_sessions_clears_pending_device_codes() {
    let store = InMemoryIdentityStore::new();
    let now = Utc.with_ymd_and_hms(2026, 12, 23, 12, 0, 0).unwrap();
    let id = |sub: &str, login: &str| ExternalIdentity {
        subject: sub.to_owned(),
        login: login.to_owned(),
        email: None,
    };
    let grp = |role| {
        vec![GroupSync {
            external_group_id: "999".to_owned(),
            name: "acme".to_owned(),
            role,
        }]
    };
    let alice = store
        .sync_login("github", &id("42", "alice"), &grp(TenantRole::Admin), now)
        .await
        .unwrap();
    let bob = store
        .sync_login("github", &id("43", "bob"), &grp(TenantRole::Member), now)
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
    let org_dev = seed_authorized_device(
        &store,
        b"org-dev",
        "ORGA2345",
        bob.user_id,
        org.tenant_id,
        now,
    )
    .await;
    let personal_dev = seed_authorized_device(
        &store,
        b"pers-dev",
        "PERS2345",
        bob.user_id,
        bob.personal_tenant_id,
        now,
    )
    .await;

    assert_eq!(
        store
            .revoke_user_sessions(&admin, bob.user_id, now)
            .await
            .unwrap(),
        0
    );
    let cand = |tok: &[u8]| NewSession {
        token_sha256: Sha256Hex::digest_bytes(tok),
        user_id: Uuid::nil(),
        tenant_id: Uuid::nil(),
        kind: SessionKind::Cli,
        expires_at: now + Duration::hours(12),
        created_at: now,
    };
    assert_eq!(
        store
            .poll_device_code(&org_dev, &cand(b"org-tok"), now)
            .await
            .unwrap(),
        DevicePoll::Unknown
    );
    let pers_tok = cand(b"pers-tok");
    assert_eq!(
        store
            .poll_device_code(&personal_dev, &pers_tok, now)
            .await
            .unwrap(),
        DevicePoll::Authorized {
            expires_at: now + Duration::hours(12)
        }
    );
    let resolved = store
        .resolve_session(&pers_tok.token_sha256, now)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (resolved.user_id, resolved.tenant_id),
        (bob.user_id, bob.personal_tenant_id)
    );
}

/// A poll after the approver's membership row disappeared between approval
/// and poll is a permanent refusal (`Denied`), not a storage error.
#[tokio::test]
async fn device_poll_denied_when_approver_loses_membership() {
    let store = InMemoryIdentityStore::new();
    let now = Utc.with_ymd_and_hms(2026, 12, 23, 12, 0, 0).unwrap();
    let outcome = store
        .sync_login(
            "github",
            &ExternalIdentity {
                subject: "42".to_owned(),
                login: "alice".to_owned(),
                email: None,
            },
            &[GroupSync {
                external_group_id: "999".to_owned(),
                name: "acme".to_owned(),
                role: TenantRole::Member,
            }],
            now,
        )
        .await
        .unwrap();
    let org = outcome
        .memberships
        .iter()
        .find(|m| m.slug == "github-org-999")
        .unwrap();
    let hash = seed_authorized_device(
        &store,
        b"denied-dev",
        "DENY2345",
        outcome.user_id,
        org.tenant_id,
        now,
    )
    .await;
    // Simulate the membership row being deleted after approval (a change
    // that bypasses the sync/admin paths, which would also drop the code).
    store
        .inner
        .lock()
        .unwrap()
        .memberships
        .remove(&(org.tenant_id, outcome.user_id));
    let cand = NewSession {
        token_sha256: Sha256Hex::digest_bytes(b"denied-tok"),
        user_id: Uuid::nil(),
        tenant_id: Uuid::nil(),
        kind: SessionKind::Cli,
        expires_at: now + Duration::hours(12),
        created_at: now,
    };
    assert_eq!(
        store.poll_device_code(&hash, &cand, now).await.unwrap(),
        DevicePoll::Denied
    );
    // No session was minted.
    assert!(
        store
            .resolve_session(&cand.token_sha256, now)
            .await
            .unwrap()
            .is_none()
    );
}

/// The minted CLI session is capped at the approving browser session's
/// expiry, and an approving session that has already expired by poll time
/// is a refusal, not a stillborn session.
#[tokio::test]
async fn device_poll_caps_cli_session_at_approver_session_expiry() {
    let store = InMemoryIdentityStore::new();
    let now = Utc.with_ymd_and_hms(2026, 12, 23, 12, 0, 0).unwrap();
    let outcome = store
        .sync_login(
            "github",
            &ExternalIdentity {
                subject: "42".to_owned(),
                login: "alice".to_owned(),
                email: None,
            },
            &[],
            now,
        )
        .await
        .unwrap();
    let cap = now + Duration::minutes(5);
    let hash = Sha256Hex::digest_bytes(b"cap-dev");
    store
        .create_device_code(&NewDeviceCode {
            device_code_sha256: hash.clone(),
            user_code: "CAPA2345".to_owned(),
            expires_at: now + Duration::minutes(10),
            created_at: now,
            next_poll_at: now,
            interval_secs: 5,
        })
        .await
        .unwrap();
    assert!(
        store
            .authorize_device_code(
                "CAPA2345",
                outcome.user_id,
                outcome.personal_tenant_id,
                cap,
                now
            )
            .await
            .unwrap()
    );
    let cand = NewSession {
        token_sha256: Sha256Hex::digest_bytes(b"cap-tok"),
        user_id: Uuid::nil(),
        tenant_id: Uuid::nil(),
        kind: SessionKind::Cli,
        expires_at: now + Duration::hours(12),
        created_at: now,
    };
    assert_eq!(
        store.poll_device_code(&hash, &cand, now).await.unwrap(),
        DevicePoll::Authorized { expires_at: cap }
    );
    let resolved = store
        .resolve_session(&cand.token_sha256, now)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(resolved.expires_at, cap);

    // Approving session already expired by poll time: denied.
    let stale_hash = Sha256Hex::digest_bytes(b"stale-dev");
    store
        .create_device_code(&NewDeviceCode {
            device_code_sha256: stale_hash.clone(),
            user_code: "STAL2345".to_owned(),
            expires_at: now + Duration::minutes(10),
            created_at: now,
            next_poll_at: now,
            interval_secs: 5,
        })
        .await
        .unwrap();
    assert!(
        store
            .authorize_device_code(
                "STAL2345",
                outcome.user_id,
                outcome.personal_tenant_id,
                now - Duration::minutes(1),
                now
            )
            .await
            .unwrap()
    );
    assert_eq!(
        store
            .poll_device_code(&stale_hash, &cand, now)
            .await
            .unwrap(),
        DevicePoll::Denied
    );
}

/// A login that prunes a stale group membership also drops the user's
/// unredeemed device approvals for that tenant.
#[tokio::test]
async fn sync_login_pruning_membership_deletes_approved_device_code() {
    let store = InMemoryIdentityStore::new();
    let now = Utc.with_ymd_and_hms(2026, 12, 23, 12, 0, 0).unwrap();
    let identity = ExternalIdentity {
        subject: "42".to_owned(),
        login: "alice".to_owned(),
        email: None,
    };
    let outcome = store
        .sync_login(
            "github",
            &identity,
            &[GroupSync {
                external_group_id: "999".to_owned(),
                name: "acme".to_owned(),
                role: TenantRole::Member,
            }],
            now,
        )
        .await
        .unwrap();
    let org = outcome
        .memberships
        .iter()
        .find(|m| m.slug == "github-org-999")
        .unwrap();
    let hash = seed_authorized_device(
        &store,
        b"prune-dev",
        "PRUN2345",
        outcome.user_id,
        org.tenant_id,
        now,
    )
    .await;
    // Second login without the group: the membership is pruned.
    store
        .sync_login("github", &identity, &[], now)
        .await
        .unwrap();
    let cand = NewSession {
        token_sha256: Sha256Hex::digest_bytes(b"prune-tok"),
        user_id: Uuid::nil(),
        tenant_id: Uuid::nil(),
        kind: SessionKind::Cli,
        expires_at: now + Duration::hours(12),
        created_at: now,
    };
    assert_eq!(
        store.poll_device_code(&hash, &cand, now).await.unwrap(),
        DevicePoll::Unknown
    );
}

#[tokio::test]
async fn local_only_admin_does_not_block_disabling_last_usable_admin() {
    let store = InMemoryIdentityStore::new();
    let now = Utc.with_ymd_and_hms(2026, 12, 23, 12, 0, 0).unwrap();
    let actor = AuthContext {
        user_id: Uuid::new_v4(),
        tenant_id: Uuid::new_v4(),
        tenant_slug: "op".to_owned(),
        role: TenantRole::Owner,
        login: "op".to_owned(),
    };
    let carol = store
        .sync_login(
            "github",
            &ExternalIdentity {
                subject: "carol".to_owned(),
                login: "carol".to_owned(),
                email: None,
            },
            &[GroupSync {
                external_group_id: "acme".to_owned(),
                name: "Acme".to_owned(),
                role: TenantRole::Member,
            }],
            now,
        )
        .await
        .unwrap();
    let group = carol
        .memberships
        .iter()
        .find(|m| m.kind == "group")
        .unwrap();
    store
        .create_local_user(&actor, "alice", "hash", now)
        .await
        .unwrap();
    // Alice can sign in; Bob is a local identity with no credential yet.
    store
        .grant_tenant_access(
            &group.tenant_id.to_string(),
            "local",
            "alice",
            TenantRole::Admin,
            now,
        )
        .await
        .unwrap();
    store
        .grant_tenant_access(
            &group.tenant_id.to_string(),
            "local",
            "bob",
            TenantRole::Admin,
            now,
        )
        .await
        .unwrap();
    let err = store
        .set_local_user_disabled(&actor, "alice", true, now)
        .await
        .unwrap_err();
    assert!(
        matches!(err, IdentityStoreError::IdentityConflict { .. }),
        "got {err:?}"
    );
}

#[tokio::test]
async fn tenant_display_name_follows_idp_rename() {
    let store = InMemoryIdentityStore::new();
    let now = Utc.with_ymd_and_hms(2026, 12, 23, 12, 0, 0).unwrap();
    let login = |name: &str| ExternalIdentity {
        subject: "alice".to_owned(),
        login: name.to_owned(),
        email: None,
    };
    let group = |name: &str| GroupSync {
        external_group_id: "acme".to_owned(),
        name: name.to_owned(),
        role: TenantRole::Member,
    };
    store
        .sync_login("github", &login("Alice Old"), &[group("Acme Old")], now)
        .await
        .unwrap();
    let outcome = store
        .sync_login("github", &login("Alice New"), &[group("Acme New")], now)
        .await
        .unwrap();
    let names: Vec<_> = outcome
        .memberships
        .iter()
        .map(|m| (m.kind.as_str(), m.display_name.as_str()))
        .collect();
    assert!(names.contains(&("personal", "Alice New")), "got {names:?}");
    assert!(names.contains(&("group", "Acme New")), "got {names:?}");
}

#[tokio::test]
async fn memory_store_matches_postgres_ordering_and_audit() {
    let store = InMemoryIdentityStore::new();
    let now = Utc.with_ymd_and_hms(2026, 12, 23, 12, 0, 0).unwrap();
    let group = |id: &str| GroupSync {
        external_group_id: id.to_owned(),
        name: id.to_owned(),
        role: TenantRole::Member,
    };
    // Same-role memberships come back by slug, not HashMap order.
    let carol = store
        .sync_login(
            "github",
            &ExternalIdentity {
                subject: "carol".to_owned(),
                login: "carol".to_owned(),
                email: None,
            },
            &[group("acme-b"), group("acme-a")],
            now,
        )
        .await
        .unwrap();
    let slugs: Vec<_> = carol.memberships.iter().map(|m| m.slug.as_str()).collect();
    assert_eq!(
        slugs,
        [
            "github-user-carol",
            "github-org-acme-a",
            "github-org-acme-b"
        ]
    );
    // Members sort by role before provider/subject (PostgreSQL order).
    let acme_a = carol
        .memberships
        .iter()
        .find(|m| m.slug == "github-org-acme-a")
        .unwrap()
        .tenant_id;
    store
        .grant_tenant_access(
            &acme_a.to_string(),
            "github",
            "carol",
            TenantRole::Admin,
            now,
        )
        .await
        .unwrap();
    store
        .grant_tenant_access(&acme_a.to_string(), "aaa", "dave", TenantRole::Member, now)
        .await
        .unwrap();
    let actor = AuthContext {
        user_id: carol.user_id,
        tenant_id: acme_a,
        tenant_slug: "github-org-acme-a".to_owned(),
        role: TenantRole::Owner,
        login: "carol".to_owned(),
    };
    let members = store.list_members(&actor).await.unwrap();
    assert_eq!(members.len(), 2);
    assert_eq!(members[0].subject, "carol");
    assert_eq!(members[0].role, TenantRole::Admin);
    // Creating a local user audits the personal membership grant.
    let alice = store
        .create_local_user(&actor, "alice", "hash", now)
        .await
        .unwrap();
    let audit = store.inner.lock().unwrap().audit.clone();
    assert!(
        audit.iter().any(|e| e.event_type == "membership_granted"
            && e.target_user_id == alice.user_id
            && e.role == Some(TenantRole::Owner)),
        "got {audit:?}"
    );
}
