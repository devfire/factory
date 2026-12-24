use chrono::{Duration, TimeZone, Utc};
use uuid::Uuid;

use super::InMemoryIdentityStore;
use crate::identity::{
    AuthContext, DevicePoll, ExternalIdentity, GroupSync, IdentityStore, NewDeviceCode, NewSession,
    SessionKind, TenantRole,
};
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
            .authorize_device_code("ABCD2345", first_user, first_tenant, now)
            .await
            .unwrap()
    );

    let reassigned = store
        .authorize_device_code("ABCD2345", Uuid::new_v4(), Uuid::new_v4(), now)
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
            .authorize_device_code(user_code, user_id, tenant_id, now)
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
        DevicePoll::Authorized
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
