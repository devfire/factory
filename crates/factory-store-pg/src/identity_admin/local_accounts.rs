//! Local account management for [`factory_core::identity_admin::IdentityAdminStore`].

use chrono::{DateTime, Utc};
use factory_core::error::IdentityStoreError;
use factory_core::identity::{AuthContext, ExternalIdentity, NewSession};
use factory_core::identity_admin::{LocalUser, PasswordChange};
use sqlx::FromRow;
use uuid::Uuid;

use super::{Tx, has_other, is_own_personal_tenant, lock_tenant};
use crate::PgStore;
use crate::db::map_sqlx_err;
use crate::identity_helpers::{
    insert_membership_audit, insert_session, lock_identity, revoke_all_user_access,
    sync_login_in_tx,
};

#[derive(FromRow)]
struct LocalUserRow {
    user_id: Uuid,
    username: String,
    disabled: bool,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

impl From<LocalUserRow> for LocalUser {
    fn from(row: LocalUserRow) -> Self {
        Self {
            user_id: row.user_id,
            username: row.username,
            disabled: row.disabled,
            created_at: row.created_at,
            updated_at: row.updated_at,
        }
    }
}

const LOCAL_USER_COLUMNS: &str =
    "user_id, username, disabled_at IS NOT NULL AS disabled, created_at, updated_at";

/// Records an account change in the actor's personal tenant.
async fn audit_account(
    tx: &mut Tx<'_>,
    actor: &AuthContext,
    target: Uuid,
    event: &str,
    now: DateTime<Utc>,
) -> Result<(), IdentityStoreError> {
    let personal: Option<Uuid> = sqlx::query_scalar(
        "SELECT t.id FROM tenants t JOIN identities i \
             ON t.slug = i.provider || '-user-' || i.external_subject \
         WHERE i.user_id = $1 AND t.kind = 'personal' LIMIT 1",
    )
    .bind(actor.user_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(map_sqlx_err)?;
    insert_membership_audit(
        tx,
        personal.unwrap_or(actor.tenant_id),
        Some(actor.user_id),
        target,
        event,
        None,
        now,
    )
    .await
    .map_err(Into::into)
}

async fn local_user(tx: &mut Tx<'_>, username: &str) -> Result<LocalUser, IdentityStoreError> {
    sqlx::query_as::<_, LocalUserRow>(&format!(
        "SELECT {LOCAL_USER_COLUMNS} FROM local_credentials WHERE username = $1"
    ))
    .bind(username)
    .fetch_optional(&mut **tx)
    .await
    .map_err(map_sqlx_err)?
    .map(LocalUser::from)
    .ok_or(IdentityStoreError::IdentityNotFound("local user"))
}

/// Refuses when disabling `user_id` would leave a shared tenant without an
/// enabled admin or owner.
async fn check_can_disable(tx: &mut Tx<'_>, user_id: Uuid) -> Result<(), IdentityStoreError> {
    let administered: Vec<(Uuid, String, String)> = sqlx::query_as(
        "SELECT t.id, t.slug, m.role FROM tenant_memberships m \
         JOIN tenants t ON t.id = m.tenant_id \
         WHERE m.user_id = $1 AND m.role IN ('owner', 'admin') ORDER BY t.id",
    )
    .bind(user_id)
    .fetch_all(&mut **tx)
    .await
    .map_err(map_sqlx_err)?;
    for (tenant_id, slug, role) in administered {
        lock_tenant(tx, tenant_id).await?;
        if is_own_personal_tenant(tx, tenant_id, user_id).await? {
            continue;
        }
        let orphaned = !has_other(tx, tenant_id, user_id, &["owner", "admin"]).await?
            || (role == "owner" && !has_other(tx, tenant_id, user_id, &["owner"]).await?);
        if orphaned {
            return Err(IdentityStoreError::IdentityConflict {
                reason: format!(
                    "the account is the last admin or owner of tenant `{slug}`; \
                     add another before disabling it"
                ),
            });
        }
    }
    Ok(())
}

impl PgStore {
    pub(super) async fn local_user_id_inner(
        &self,
        username: &str,
    ) -> Result<Option<Uuid>, IdentityStoreError> {
        sqlx::query_scalar("SELECT user_id FROM local_credentials WHERE username = $1")
            .bind(username)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| IdentityStoreError::from(map_sqlx_err(e)))
    }

    pub(super) async fn local_credential_of_inner(
        &self,
        user_id: Uuid,
    ) -> Result<Option<(String, String)>, IdentityStoreError> {
        sqlx::query_as(
            "SELECT username, password_hash FROM local_credentials \
             WHERE user_id = $1 AND disabled_at IS NULL",
        )
        .bind(user_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| IdentityStoreError::from(map_sqlx_err(e)))
    }

    pub(super) async fn list_local_users_inner(
        &self,
    ) -> Result<Vec<LocalUser>, IdentityStoreError> {
        let rows = sqlx::query_as::<_, LocalUserRow>(&format!(
            "SELECT {LOCAL_USER_COLUMNS} FROM local_credentials ORDER BY username"
        ))
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        Ok(rows.into_iter().map(LocalUser::from).collect())
    }

    pub(super) async fn create_local_user_inner(
        &self,
        actor: &AuthContext,
        username: &str,
        password_hash: &str,
        now: DateTime<Utc>,
    ) -> Result<LocalUser, IdentityStoreError> {
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;
        lock_identity(&mut tx, "local", username).await?;
        if local_user(&mut tx, username).await.is_ok() {
            return Err(IdentityStoreError::IdentityConflict {
                reason: "a local user with that name already exists".to_owned(),
            });
        }
        let identity = ExternalIdentity {
            subject: username.to_owned(),
            login: username.to_owned(),
            email: None,
        };
        let outcome = sync_login_in_tx(&mut tx, "local", &identity, &[], now).await?;
        sqlx::query(
            "INSERT INTO local_credentials (user_id, username, password_hash, created_at, updated_at) \
             VALUES ($1, $2, $3, $4, $4)",
        )
        .bind(outcome.user_id)
        .bind(username)
        .bind(password_hash)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;
        audit_account(&mut tx, actor, outcome.user_id, "account_created", now).await?;
        let created = local_user(&mut tx, username).await?;
        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(created)
    }

    pub(super) async fn set_local_password_inner(
        &self,
        actor: &AuthContext,
        username: &str,
        password_hash: &str,
        change: PasswordChange<'_>,
        now: DateTime<Utc>,
    ) -> Result<(), IdentityStoreError> {
        let (current_hash, event) = match change {
            PasswordChange::Reset => (None, "password_reset"),
            PasswordChange::Own { current_hash } => (Some(current_hash), "password_changed"),
        };
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;
        lock_identity(&mut tx, "local", username).await?;
        let user_id: Option<Uuid> = sqlx::query_scalar(
            "UPDATE local_credentials SET password_hash = $2, updated_at = $3 \
             WHERE username = $1 \
               AND ($4::text IS NULL OR (password_hash = $4 AND disabled_at IS NULL)) \
             RETURNING user_id",
        )
        .bind(username)
        .bind(password_hash)
        .bind(now)
        .bind(current_hash)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;
        let Some(user_id) = user_id else {
            return Err(match change {
                PasswordChange::Reset => IdentityStoreError::IdentityNotFound("local user"),
                PasswordChange::Own { .. } => IdentityStoreError::IdentityConflict {
                    reason: "the account changed while the password was being replaced".to_owned(),
                },
            });
        };
        revoke_all_user_access(&mut tx, user_id, now).await?;
        audit_account(&mut tx, actor, user_id, event, now).await?;
        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(())
    }

    pub(super) async fn set_local_user_disabled_inner(
        &self,
        actor: &AuthContext,
        username: &str,
        disabled: bool,
        now: DateTime<Utc>,
    ) -> Result<LocalUser, IdentityStoreError> {
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;
        lock_identity(&mut tx, "local", username).await?;
        let user = local_user(&mut tx, username).await?;
        if user.disabled == disabled {
            return Ok(user);
        }
        if disabled {
            check_can_disable(&mut tx, user.user_id).await?;
        }
        sqlx::query(
            "UPDATE local_credentials SET disabled_at = $2, updated_at = $3 WHERE username = $1",
        )
        .bind(username)
        .bind(disabled.then_some(now))
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;
        if disabled {
            revoke_all_user_access(&mut tx, user.user_id, now).await?;
        }
        let event = if disabled {
            "account_disabled"
        } else {
            "account_enabled"
        };
        audit_account(&mut tx, actor, user.user_id, event, now).await?;
        let updated = local_user(&mut tx, username).await?;
        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(updated)
    }

    pub(super) async fn create_local_session_inner(
        &self,
        username: &str,
        verified_hash: &str,
        session: &NewSession,
    ) -> Result<bool, IdentityStoreError> {
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;
        // The row lock orders this against a reset or disable, which update
        // the row before revoking sessions.
        let user_id: Option<Uuid> = sqlx::query_scalar(
            "SELECT user_id FROM local_credentials \
             WHERE username = $1 AND password_hash = $2 AND disabled_at IS NULL FOR SHARE",
        )
        .bind(username)
        .bind(verified_hash)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;
        if user_id != Some(session.user_id) {
            return Ok(false);
        }
        insert_session(&mut tx, session).await?;
        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(true)
    }
}
