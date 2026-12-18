//! Synchronous seeding helper for tests: mirrors a device-flow login
//! (GitHub user + personal tenant + CLI session) in the in-memory store.

use chrono::{DateTime, Utc};
use uuid::Uuid;

use crate::identity::SessionKind;
use crate::identity::TenantRole;
use crate::identity_memory::{InMemoryIdentityStore, SessionRec, TenantRec};

impl InMemoryIdentityStore {
    /// Creates a GitHub user + personal tenant + CLI session for `raw_token`.
    #[must_use]
    pub fn seed_cli_session(
        &self,
        subject: &str,
        login: &str,
        raw_token: &str,
        expires_at: DateTime<Utc>,
        now: DateTime<Utc>,
    ) -> Uuid {
        self.seed_session(subject, login, raw_token, SessionKind::Cli, expires_at, now)
    }

    /// Like [`Self::seed_cli_session`] with an explicit session kind.
    #[must_use]
    pub fn seed_session(
        &self,
        subject: &str,
        login: &str,
        raw_token: &str,
        kind: SessionKind,
        expires_at: DateTime<Utc>,
        now: DateTime<Utc>,
    ) -> Uuid {
        let mut inner = self.inner.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let user_id = Uuid::new_v4();
        inner
            .identities
            .insert(("github".to_owned(), subject.to_owned()), user_id);
        inner.logins.insert(user_id, login.to_owned());
        let tenant_id = Uuid::new_v4();
        inner.tenants.insert(
            tenant_id,
            TenantRec {
                slug: format!("github-user-{subject}"),
                display_name: login.to_owned(),
                kind: "personal".to_owned(),
                source_provider: Some("github".to_owned()),
                source_group_id: Some(subject.to_owned()),
            },
        );
        inner
            .memberships
            .insert((tenant_id, user_id), TenantRole::Owner);
        inner.sessions.insert(
            crate::ids::Sha256Hex::digest_bytes(raw_token.as_bytes())
                .as_str()
                .to_owned(),
            SessionRec {
                user_id,
                tenant_id,
                kind,
                expires_at,
                revoked_at: None,
                created_at: now,
            },
        );
        user_id
    }
}
