//! Local-login account provisioning at startup.

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use factory_core::identity::IdentityStore;
use factory_core::local_auth;
use factory_core::ports::SystemClock;
use factory_store_pg::PgStore;
use secrecy::{ExposeSecret, SecretString};
use tracing::info;

use crate::ops::ServeArgs;

/// Stores the configured password if it differs from the current one and
/// returns whether it did. Storing a password signs the user out, so an
/// unchanged one must not be written again on every restart.
async fn apply_local_password(
    store: &impl IdentityStore,
    username: &str,
    password: &SecretString,
    now: DateTime<Utc>,
) -> Result<bool> {
    let stored = store
        .local_password_hash(username)
        .await
        .context("failed to read the local credential")?;
    let password = password.clone();
    let new_hash = tokio::task::spawn_blocking(move || {
        let password = password.expose_secret();
        if stored.is_some_and(|phc| local_auth::verify_password(password, &phc)) {
            return Ok(None);
        }
        local_auth::hash_password(password).map(Some)
    })
    .await
    .context("password hashing task failed")??;
    let Some(hash) = new_hash else {
        return Ok(false);
    };
    store
        .upsert_local_user(username, &hash, now)
        .await
        .context("failed to provision local user")?;
    Ok(true)
}

/// Provisions the local-login account at startup. With an explicit
/// password this also acts as a reset; without one, a random password is
/// generated and printed to stderr exactly once — only when no local
/// account exists yet, so restarts never rotate it silently.
pub(super) async fn provision_local_user(
    store: &PgStore,
    opts: &ServeArgs,
    clock: &SystemClock,
) -> Result<()> {
    if !opts.local_login {
        return Ok(());
    }
    let username = local_auth::normalize_username(&opts.local_username).context(
        "invalid FACTORY_LOCAL_USERNAME (1-64 chars of [a-z0-9._-], starting alphanumeric)",
    )?;
    let now = factory_core::ports::Clock::now(clock);
    let explicit_password = opts
        .local_password
        .as_ref()
        .filter(|p| !p.expose_secret().trim().is_empty());
    if let Some(password) = explicit_password {
        local_auth::validate_password(password.expose_secret())
            .context("invalid FACTORY_LOCAL_PASSWORD")?;
        let changed = apply_local_password(store, &username, password, now).await?;
        info!(%username, changed, "local login enabled (password from FACTORY_LOCAL_PASSWORD)");
        return Ok(());
    }
    if store
        .has_local_user()
        .await
        .context("failed to check local users")?
    {
        // Some other account exists: the configured username must be it.
        // Otherwise nobody passes require_operator for this deployment.
        let configured_exists = store
            .local_password_hash(&username)
            .await
            .context("failed to check local users")?
            .is_some();
        if !configured_exists {
            anyhow::bail!(
                "FACTORY_LOCAL_USERNAME is {username:?} but no such local account exists; \
                 set FACTORY_LOCAL_PASSWORD to provision it (or fix FACTORY_LOCAL_USERNAME)"
            );
        }
        info!(%username, "local login enabled (existing account)");
        return Ok(());
    }
    let password = local_auth::generate_password();
    let hash = {
        let password = password.clone();
        tokio::task::spawn_blocking(move || local_auth::hash_password(&password))
            .await
            .context("password hashing task failed")??
    };
    // Insert-if-absent: a second replica racing first start must not
    // overwrite this credential nor print its own password as the valid one.
    let inserted = store
        .insert_local_user_if_absent(&username, &hash, now)
        .await
        .context("failed to provision local user")?;
    if !inserted {
        info!(%username, "local login enabled (existing account)");
        return Ok(());
    }
    // The one place a plaintext password is ever printed: first startup,
    // operator's own stderr/docker log. Only the hash is persisted.
    eprintln!();
    eprintln!("==============================================================");
    eprintln!("  Factory local login created — save this password, it");
    eprintln!("  will not be shown again:");
    eprintln!();
    eprintln!("    username: {username}");
    eprintln!("    password: {password}");
    eprintln!();
    eprintln!("  Sign in at /ui, or set FACTORY_LOCAL_PASSWORD to choose");
    eprintln!("  (or reset) it. See `docker compose logs factory` to");
    eprintln!("  find this again before first sign-in.");
    eprintln!("==============================================================");
    eprintln!();
    Ok(())
}

#[cfg(test)]
mod tests {
    use factory_core::identity::{NewSession, SessionKind};
    use factory_core::identity_memory::InMemoryIdentityStore;
    use factory_core::ids::Sha256Hex;

    use super::*;

    #[tokio::test]
    async fn insert_local_user_if_absent_only_inserts_once() {
        let store = InMemoryIdentityStore::new();
        let now = Utc::now();
        assert!(
            store
                .insert_local_user_if_absent("admin", "hash-one", now)
                .await
                .unwrap()
        );
        assert!(
            !store
                .insert_local_user_if_absent("admin", "hash-two", now)
                .await
                .unwrap()
        );
        assert_eq!(
            store.local_password_hash("admin").await.unwrap().as_deref(),
            Some("hash-one")
        );
    }

    #[tokio::test]
    async fn restart_keeps_sessions_unless_the_password_changed() {
        let store = InMemoryIdentityStore::new();
        let now = Utc::now();
        let original = SecretString::from("correct horse battery");
        assert!(
            apply_local_password(&store, "admin", &original, now)
                .await
                .unwrap()
        );
        let user = store
            .sync_login(
                "local",
                &factory_core::identity::ExternalIdentity {
                    subject: "admin".to_owned(),
                    login: "admin".to_owned(),
                    email: None,
                },
                &[],
                now,
            )
            .await
            .unwrap();
        let token = Sha256Hex::digest_bytes(b"session");
        store
            .create_session(&NewSession {
                token_sha256: token.clone(),
                user_id: user.user_id,
                tenant_id: user.personal_tenant_id,
                kind: SessionKind::Browser,
                expires_at: now + chrono::Duration::hours(12),
                created_at: now,
            })
            .await
            .unwrap();

        for (password, survives) in [
            (original, true),
            (SecretString::from("another long password"), false),
        ] {
            let changed = apply_local_password(&store, "admin", &password, now)
                .await
                .unwrap();
            assert_eq!(changed, !survives);
            let session = store.resolve_session(&token, now).await.unwrap();
            assert_eq!(session.is_some(), survives);
        }
    }
}
