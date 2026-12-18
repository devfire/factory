use chrono::{Duration, TimeZone, Utc};
use factory_core::ids::Sha256Hex;
use factory_core::ports::{NewUiSession, RunStore, SessionStore};
use factory_store_pg::PgStore;
use sqlx::PgPool;

#[sqlx::test(migrations = "./migrations")]
async fn pg_ui_session_lifecycle_and_sweep_prune(pool: PgPool) {
    let store = PgStore::new(pool);
    let now = Utc.with_ymd_and_hms(2026, 12, 17, 12, 0, 0).unwrap();

    let token_hash = Sha256Hex::digest_bytes(b"opaque-session-token-1");
    let key_hash = Sha256Hex::digest_bytes(b"alice-api-key-1234567890");
    let session = NewUiSession {
        token_sha256: token_hash.clone(),
        principal: "alice".to_owned(),
        api_key_sha256: key_hash.clone(),
        expires_at: now + Duration::hours(12),
        created_at: now,
    };
    store.create_session(&session).await.unwrap();

    // Resolves before expiry with the stored api_key_sha256.
    let resolved = store.resolve_session(&token_hash, now).await.unwrap().unwrap();
    assert_eq!(resolved.principal, "alice");
    assert_eq!(resolved.api_key_sha256, key_hash);
    assert_eq!(resolved.expires_at, now + Duration::hours(12));

    // Returns None once expired (at exact boundary and after).
    assert!(
        store
            .resolve_session(&token_hash, now + Duration::hours(12))
            .await
            .unwrap()
            .is_none()
    );

    // Revoke removes the row; revoking again is a no-op.
    store.revoke_session(&token_hash).await.unwrap();
    assert!(store.resolve_session(&token_hash, now).await.unwrap().is_none());
    store.revoke_session(&token_hash).await.unwrap();

    // Insert 2 expired and 1 active session; sweep_maintenance prunes only expired (bounded).
    for (idx, offset_secs) in [(0, -120_i64), (1, -60), (2, 3600)] {
        let s = NewUiSession {
            token_sha256: Sha256Hex::digest_bytes(format!("tok-{idx}").as_bytes()),
            principal: "alice".to_owned(),
            api_key_sha256: key_hash.clone(),
            expires_at: now + Duration::seconds(offset_secs),
            created_at: now - Duration::hours(1),
        };
        store.create_session(&s).await.unwrap();
    }

    let report_1 = store.sweep_maintenance(now, 1).await.unwrap();
    assert_eq!(report_1.expired_sessions, 1);

    let report_2 = store.sweep_maintenance(now, 10).await.unwrap();
    assert_eq!(report_2.expired_sessions, 1);

    // Active session remains intact.
    let active_hash = Sha256Hex::digest_bytes(b"tok-2");
    assert!(store.resolve_session(&active_hash, now).await.unwrap().is_some());
}
