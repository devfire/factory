use chrono::{Duration, TimeZone, Utc};
use uuid::Uuid;

use super::InMemoryIdentityStore;
use crate::identity::{IdentityStore, NewDeviceCode};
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
