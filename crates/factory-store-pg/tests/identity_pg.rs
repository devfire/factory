use chrono::{Duration, TimeZone, Utc};
use factory_core::identity::{
    DevicePoll, ExternalIdentity, IdentityStore, NewAuthRequest, NewDeviceCode, NewSession,
    SessionKind,
};
use factory_core::ids::Sha256Hex;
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
            .authorize_device_code(
                "ABCD2345",
                outcome.user_id,
                outcome.personal_tenant_id,
                now + Duration::hours(12),
                now,
            )
            .await
            .unwrap()
    );
    assert!(matches!(
        store
            .poll_device_code(&device_hash, &candidate, now)
            .await
            .unwrap(),
        DevicePoll::Authorized { .. }
    ));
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
