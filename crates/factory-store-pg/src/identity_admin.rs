//! [`IdentityAdminStore`] on PostgreSQL.
//!
//! Every mutation takes the identity advisory lock of its target (which login
//! sync also takes), then locks the affected tenant rows, so last-admin checks
//! cannot race each other.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use factory_core::error::StoreError;
use factory_core::identity::{AuthContext, ExternalIdentity, NewSession, TenantRole};
use factory_core::identity_admin::{
    IdentityAdminStore, LocalUser, MembershipChange, PasswordChange, RemovedMembership,
    TenantMember, check_membership_change,
};
use sqlx::{FromRow, PgConnection, Postgres, Transaction};
use uuid::Uuid;

use crate::PgStore;
use crate::db::map_sqlx_err;
use crate::identity_helpers::{
    MembershipSource, insert_membership_audit, insert_session, lock_identity, parse_role,
    revoke_all_user_access, sync_login_in_tx, upsert_membership,
};

type Tx<'a> = Transaction<'a, Postgres>;

#[derive(FromRow)]
struct MemberRow {
    user_id: Uuid,
    provider: String,
    subject: String,
    login: String,
    role: String,
    source: String,
    disabled: bool,
}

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

/// Members of `tenant_id`, or only `user_id`.
async fn members(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    user_id: Option<Uuid>,
) -> Result<Vec<TenantMember>, StoreError> {
    let rows = sqlx::query_as::<_, MemberRow>(
        "SELECT m.user_id, i.provider, i.external_subject AS subject, \
                COALESCE(i.external_login, '') AS login, m.role, m.source, \
                c.disabled_at IS NOT NULL AS disabled \
         FROM tenant_memberships m \
         JOIN LATERAL (SELECT provider, external_subject, external_login FROM identities \
                       WHERE user_id = m.user_id ORDER BY provider, external_subject LIMIT 1) i \
              ON TRUE \
         LEFT JOIN local_credentials c ON c.user_id = m.user_id \
         WHERE m.tenant_id = $1 AND ($2::uuid IS NULL OR m.user_id = $2) \
         ORDER BY CASE m.role WHEN 'owner' THEN 0 WHEN 'admin' THEN 1 ELSE 2 END, \
                  i.provider, i.external_subject",
    )
    .bind(tenant_id)
    .bind(user_id)
    .fetch_all(conn)
    .await
    .map_err(map_sqlx_err)?;
    rows.into_iter()
        .map(|row| {
            Ok(TenantMember {
                user_id: row.user_id,
                provider: row.provider,
                subject: row.subject,
                login: row.login,
                role: parse_role(&row.role)?,
                source: row.source,
                disabled: row.disabled,
            })
        })
        .collect()
}

async fn member(
    tx: &mut Tx<'_>,
    tenant_id: Uuid,
    user_id: Uuid,
) -> Result<TenantMember, StoreError> {
    members(tx, tenant_id, Some(user_id))
        .await?
        .pop()
        .ok_or(StoreError::IdentityNotFound("tenant member"))
}

/// Takes the identity locks of every identity of `user_id`.
async fn lock_user(tx: &mut Tx<'_>, user_id: Uuid) -> Result<(), StoreError> {
    let identities: Vec<(String, String)> = sqlx::query_as(
        "SELECT provider, external_subject FROM identities WHERE user_id = $1 ORDER BY 1, 2",
    )
    .bind(user_id)
    .fetch_all(&mut **tx)
    .await
    .map_err(map_sqlx_err)?;
    for (provider, subject) in identities {
        lock_identity(tx, &provider, &subject).await?;
    }
    Ok(())
}

/// Locks the tenant against other membership changes and returns its kind.
/// `NO KEY` leaves foreign-key inserts (runs, sessions) unblocked.
async fn lock_tenant(tx: &mut Tx<'_>, tenant_id: Uuid) -> Result<String, StoreError> {
    sqlx::query_scalar("SELECT kind FROM tenants WHERE id = $1 FOR NO KEY UPDATE")
        .bind(tenant_id)
        .fetch_optional(&mut **tx)
        .await
        .map_err(map_sqlx_err)?
        .ok_or_else(|| StoreError::TenantNotFound(tenant_id.to_string()))
}

async fn role_of(
    tx: &mut Tx<'_>,
    tenant_id: Uuid,
    user_id: Uuid,
) -> Result<Option<(TenantRole, String)>, StoreError> {
    let row: Option<(String, String)> = sqlx::query_as(
        "SELECT role, source FROM tenant_memberships WHERE tenant_id = $1 AND user_id = $2",
    )
    .bind(tenant_id)
    .bind(user_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(map_sqlx_err)?;
    row.map(|(role, source)| Ok((parse_role(&role)?, source)))
        .transpose()
}

/// The actor's role now, not the one their session was resolved with.
async fn actor_role(tx: &mut Tx<'_>, actor: &AuthContext) -> Result<TenantRole, StoreError> {
    Ok(role_of(tx, actor.tenant_id, actor.user_id)
        .await?
        .map_or(TenantRole::Member, |(role, _)| role))
}

async fn is_own_personal_tenant(
    tx: &mut Tx<'_>,
    tenant_id: Uuid,
    user_id: Uuid,
) -> Result<bool, StoreError> {
    sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM tenants t JOIN identities i \
             ON t.slug = i.provider || '-user-' || i.external_subject \
             WHERE t.id = $1 AND t.kind = 'personal' AND i.user_id = $2)",
    )
    .bind(tenant_id)
    .bind(user_id)
    .fetch_one(&mut **tx)
    .await
    .map_err(map_sqlx_err)
}

/// Whether someone other than `user_id`, able to sign in, holds one of `roles`.
async fn has_other(
    tx: &mut Tx<'_>,
    tenant_id: Uuid,
    user_id: Uuid,
    roles: &[&str],
) -> Result<bool, StoreError> {
    sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM tenant_memberships m \
             WHERE m.tenant_id = $1 AND m.user_id <> $2 AND m.role = ANY($3::text[]) \
               AND NOT EXISTS(SELECT 1 FROM local_credentials c \
                   WHERE c.user_id = m.user_id AND c.disabled_at IS NOT NULL))",
    )
    .bind(tenant_id)
    .bind(user_id)
    .bind(roles)
    .fetch_one(&mut **tx)
    .await
    .map_err(map_sqlx_err)
}

/// Applies the role rules to changing `user_id` from `current` to `new`.
async fn check_change(
    tx: &mut Tx<'_>,
    tenant_id: Uuid,
    tenant_kind: &str,
    actor_role: TenantRole,
    user_id: Uuid,
    current: Option<TenantRole>,
    new: Option<TenantRole>,
) -> Result<(), StoreError> {
    check_membership_change(&MembershipChange {
        actor_role,
        tenant_kind,
        current,
        new,
        own_personal_tenant: is_own_personal_tenant(tx, tenant_id, user_id).await?,
        other_admin: has_other(tx, tenant_id, user_id, &["owner", "admin"]).await?,
        other_owner: has_other(tx, tenant_id, user_id, &["owner"]).await?,
    })
}

async fn revoke_tenant_access(
    tx: &mut Tx<'_>,
    tenant_id: Uuid,
    user_id: Uuid,
    now: DateTime<Utc>,
) -> Result<u64, StoreError> {
    // Device approvals first, as in `revoke_all_user_access`.
    sqlx::query(
        "DELETE FROM oauth_device_codes \
         WHERE user_id = $1 AND tenant_id = $2 AND consumed_at IS NULL",
    )
    .bind(user_id)
    .bind(tenant_id)
    .execute(&mut **tx)
    .await
    .map_err(map_sqlx_err)?;
    let res = sqlx::query(
        "UPDATE sessions SET revoked_at = $3 WHERE user_id = $1 AND tenant_id = $2 \
         AND revoked_at IS NULL AND expires_at > $3",
    )
    .bind(user_id)
    .bind(tenant_id)
    .bind(now)
    .execute(&mut **tx)
    .await
    .map_err(map_sqlx_err)?;
    Ok(res.rows_affected())
}

/// Records an account change in the actor's personal tenant.
async fn audit_account(
    tx: &mut Tx<'_>,
    actor: &AuthContext,
    target: Uuid,
    event: &str,
    now: DateTime<Utc>,
) -> Result<(), StoreError> {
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
}

async fn local_user(tx: &mut Tx<'_>, username: &str) -> Result<LocalUser, StoreError> {
    sqlx::query_as::<_, LocalUserRow>(&format!(
        "SELECT {LOCAL_USER_COLUMNS} FROM local_credentials WHERE username = $1"
    ))
    .bind(username)
    .fetch_optional(&mut **tx)
    .await
    .map_err(map_sqlx_err)?
    .map(LocalUser::from)
    .ok_or(StoreError::IdentityNotFound("local user"))
}

/// Refuses when disabling `user_id` would leave a shared tenant without an
/// enabled admin or owner.
async fn check_can_disable(tx: &mut Tx<'_>, user_id: Uuid) -> Result<(), StoreError> {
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
            return Err(StoreError::IdentityConflict {
                reason: format!(
                    "the account is the last admin or owner of tenant `{slug}`; \
                     add another before disabling it"
                ),
            });
        }
    }
    Ok(())
}

#[async_trait]
impl IdentityAdminStore for PgStore {
    async fn list_members(&self, actor: &AuthContext) -> Result<Vec<TenantMember>, StoreError> {
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;
        if !actor_role(&mut tx, actor).await?.is_admin() {
            return Err(StoreError::Forbidden {
                reason: "listing memberships requires tenant admin role".to_owned(),
            });
        }
        members(&mut tx, actor.tenant_id, None).await
    }

    async fn add_member(
        &self,
        actor: &AuthContext,
        provider: &str,
        subject: &str,
        role: TenantRole,
        allow_personal: bool,
        now: DateTime<Utc>,
    ) -> Result<TenantMember, StoreError> {
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;
        lock_identity(&mut tx, provider, subject).await?;
        let kind = lock_tenant(&mut tx, actor.tenant_id).await?;
        let actor_role = actor_role(&mut tx, actor).await?;
        // Refuse before looking the account up, so this is no existence oracle.
        if !actor_role.is_admin() || (kind == "personal" && !allow_personal) {
            return Err(StoreError::Forbidden {
                reason: if actor_role.is_admin() {
                    "members cannot be added to a personal tenant".to_owned()
                } else {
                    "managing memberships requires tenant admin role".to_owned()
                },
            });
        }
        // A local identity without a credential is not an account yet.
        let user_id: Uuid = sqlx::query_scalar(
            "SELECT i.user_id FROM identities i WHERE i.provider = $1 AND i.external_subject = $2 \
             AND (i.provider <> 'local' \
                  OR EXISTS(SELECT 1 FROM local_credentials c WHERE c.user_id = i.user_id))",
        )
        .bind(provider)
        .bind(subject)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx_err)?
        .ok_or(StoreError::IdentityNotFound("user"))?;
        if role_of(&mut tx, actor.tenant_id, user_id).await?.is_some() {
            return Err(StoreError::IdentityConflict {
                reason: "already a member; change their role instead".to_owned(),
            });
        }
        check_change(
            &mut tx,
            actor.tenant_id,
            &kind,
            actor_role,
            user_id,
            None,
            Some(role),
        )
        .await?;
        // Sessions orphaned by an earlier loss of membership stay dead.
        revoke_tenant_access(&mut tx, actor.tenant_id, user_id, now).await?;
        sqlx::query("DELETE FROM tenant_membership_removals WHERE tenant_id = $1 AND user_id = $2")
            .bind(actor.tenant_id)
            .bind(user_id)
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx_err)?;
        upsert_membership(
            &mut tx,
            actor.tenant_id,
            user_id,
            role,
            MembershipSource::Grant,
            now,
        )
        .await?;
        insert_membership_audit(
            &mut tx,
            actor.tenant_id,
            Some(actor.user_id),
            user_id,
            "membership_granted",
            Some(role),
            now,
        )
        .await?;
        let added = member(&mut tx, actor.tenant_id, user_id).await?;
        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(added)
    }

    async fn set_member_role(
        &self,
        actor: &AuthContext,
        user_id: Uuid,
        role: TenantRole,
        now: DateTime<Utc>,
    ) -> Result<TenantMember, StoreError> {
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;
        lock_user(&mut tx, user_id).await?;
        let kind = lock_tenant(&mut tx, actor.tenant_id).await?;
        let actor_role = actor_role(&mut tx, actor).await?;
        actor.require_admin("changing a member's role")?;
        let (current, source) = role_of(&mut tx, actor.tenant_id, user_id)
            .await?
            .ok_or(StoreError::IdentityNotFound("tenant member"))?;
        check_change(
            &mut tx,
            actor.tenant_id,
            &kind,
            actor_role,
            user_id,
            Some(current),
            Some(role),
        )
        .await?;
        if current != role {
            let source = if source != "grant" && kind == "group" {
                MembershipSource::Override
            } else {
                MembershipSource::Grant
            };
            upsert_membership(&mut tx, actor.tenant_id, user_id, role, source, now).await?;
            insert_membership_audit(
                &mut tx,
                actor.tenant_id,
                Some(actor.user_id),
                user_id,
                "membership_role_changed",
                Some(role),
                now,
            )
            .await?;
        }
        let updated = member(&mut tx, actor.tenant_id, user_id).await?;
        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(updated)
    }

    async fn remove_member(
        &self,
        actor: &AuthContext,
        user_id: Uuid,
        now: DateTime<Utc>,
    ) -> Result<RemovedMembership, StoreError> {
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;
        lock_user(&mut tx, user_id).await?;
        let kind = lock_tenant(&mut tx, actor.tenant_id).await?;
        let actor_role = actor_role(&mut tx, actor).await?;
        actor.require_admin("removing a member")?;
        let (current, _) = role_of(&mut tx, actor.tenant_id, user_id)
            .await?
            .ok_or(StoreError::IdentityNotFound("tenant member"))?;
        check_change(
            &mut tx,
            actor.tenant_id,
            &kind,
            actor_role,
            user_id,
            Some(current),
            None,
        )
        .await?;
        let sessions_revoked = revoke_tenant_access(&mut tx, actor.tenant_id, user_id, now).await?;
        sqlx::query("DELETE FROM tenant_memberships WHERE tenant_id = $1 AND user_id = $2")
            .bind(actor.tenant_id)
            .bind(user_id)
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx_err)?;
        sqlx::query(
            "INSERT INTO tenant_membership_removals (tenant_id, user_id, removed_at) \
             VALUES ($1, $2, $3) \
             ON CONFLICT (tenant_id, user_id) DO UPDATE SET removed_at = EXCLUDED.removed_at",
        )
        .bind(actor.tenant_id)
        .bind(user_id)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;
        insert_membership_audit(
            &mut tx,
            actor.tenant_id,
            Some(actor.user_id),
            user_id,
            "membership_removed",
            None,
            now,
        )
        .await?;
        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(RemovedMembership { sessions_revoked })
    }

    async fn local_user_id(&self, username: &str) -> Result<Option<Uuid>, StoreError> {
        sqlx::query_scalar("SELECT user_id FROM local_credentials WHERE username = $1")
            .bind(username)
            .fetch_optional(&self.pool)
            .await
            .map_err(map_sqlx_err)
    }

    async fn local_credential_of(
        &self,
        user_id: Uuid,
    ) -> Result<Option<(String, String)>, StoreError> {
        sqlx::query_as(
            "SELECT username, password_hash FROM local_credentials \
             WHERE user_id = $1 AND disabled_at IS NULL",
        )
        .bind(user_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_err)
    }

    async fn list_local_users(&self) -> Result<Vec<LocalUser>, StoreError> {
        let rows = sqlx::query_as::<_, LocalUserRow>(&format!(
            "SELECT {LOCAL_USER_COLUMNS} FROM local_credentials ORDER BY username"
        ))
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        Ok(rows.into_iter().map(LocalUser::from).collect())
    }

    async fn create_local_user(
        &self,
        actor: &AuthContext,
        username: &str,
        password_hash: &str,
        now: DateTime<Utc>,
    ) -> Result<LocalUser, StoreError> {
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;
        lock_identity(&mut tx, "local", username).await?;
        if local_user(&mut tx, username).await.is_ok() {
            return Err(StoreError::IdentityConflict {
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

    async fn set_local_password(
        &self,
        actor: &AuthContext,
        username: &str,
        password_hash: &str,
        change: PasswordChange<'_>,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError> {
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
                PasswordChange::Reset => StoreError::IdentityNotFound("local user"),
                PasswordChange::Own { .. } => StoreError::IdentityConflict {
                    reason: "the account changed while the password was being replaced".to_owned(),
                },
            });
        };
        revoke_all_user_access(&mut tx, user_id, now).await?;
        audit_account(&mut tx, actor, user_id, event, now).await?;
        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(())
    }

    async fn set_local_user_disabled(
        &self,
        actor: &AuthContext,
        username: &str,
        disabled: bool,
        now: DateTime<Utc>,
    ) -> Result<LocalUser, StoreError> {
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

    async fn create_local_session(
        &self,
        username: &str,
        verified_hash: &str,
        session: &NewSession,
    ) -> Result<bool, StoreError> {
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
