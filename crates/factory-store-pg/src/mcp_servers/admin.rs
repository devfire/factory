use async_trait::async_trait;
use chrono::{DateTime, Utc};
use factory_core::error::McpStoreError;
use factory_core::events::ChangeEvent;
use factory_core::identity::AuthContext;
use factory_core::ids::{McpServerId, WorkflowId};
use factory_core::mcp::{
    MAX_MCP_SERVERS_PER_SET, McpAdminStore, McpAuthMode, McpAuthStatus, McpServerPatch,
    McpServerRecord, NewMcpServer, WorkflowMcpBinding, validate_binding_ceiling,
};
use sqlx::{FromRow, Postgres, Transaction};
use uuid::Uuid;

use crate::PgStore;
use crate::db::{is_unique_violation, map_sqlx_err, notify_change_tx};
use crate::workflow_rows::{ensure_workflow_exists, lock_workflow_tx};

use super::{COLUMNS, McpServerRow, insert_audit_tx, tools_json};

#[derive(FromRow)]
struct BindingRow {
    workflow_id: Uuid,
    mcp_server_id: Uuid,
    name: String,
    allowed_tools_json: Option<serde_json::Value>,
}

fn binding(row: BindingRow) -> Result<WorkflowMcpBinding, McpStoreError> {
    Ok(WorkflowMcpBinding {
        workflow_id: row.workflow_id,
        mcp_server_id: McpServerId::from_uuid(row.mcp_server_id),
        name: row.name,
        allowed_tools: crate::mcp_servers::parse_tools_opt(row.allowed_tools_json.as_ref())?,
    })
}

const BINDING_SQL: &str = "SELECT b.workflow_id, b.mcp_server_id, s.name, b.allowed_tools_json \
    FROM workflow_mcp_servers b JOIN mcp_servers s ON s.tenant_id=b.tenant_id AND s.id=b.mcp_server_id \
    WHERE b.tenant_id=$1 AND b.workflow_id=$2 ORDER BY s.name";

/// Wakes the workflow page's live stream: a binding change alters what it
/// renders, so it is published as a workflow change, not a bare audit row.
async fn notify_workflow(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: Uuid,
    workflow_id: Uuid,
) -> Result<(), McpStoreError> {
    notify_change_tx(
        tx,
        &ChangeEvent::Workflow {
            tenant_id,
            workflow_id: WorkflowId::from_uuid(workflow_id),
        },
    )
    .await?;
    Ok(())
}

#[async_trait]
impl McpAdminStore for PgStore {
    async fn create_mcp_server(
        &self,
        auth: &AuthContext,
        new: &NewMcpServer,
        now: DateTime<Utc>,
    ) -> Result<McpServerRecord, McpStoreError> {
        auth.require_admin("creating MCP servers")?;
        let status = match new.auth_mode {
            McpAuthMode::None => McpAuthStatus::NotRequired,
            McpAuthMode::OAuth2 => McpAuthStatus::PendingAuth,
        };
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;
        let row = sqlx::query_as::<_, McpServerRow>(&format!(
            "INSERT INTO mcp_servers (id, tenant_id, name, transport, endpoint_url, auth_mode, auth_status, oauth_scopes, oauth_client_profile, created_by_user_id, created_at, updated_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$11) RETURNING {COLUMNS}"))
            .bind(new.id.as_uuid()).bind(auth.tenant_id).bind(new.name.as_str()).bind(new.transport.as_db_str())
            .bind(new.endpoint_url.as_str()).bind(new.auth_mode.as_db_str()).bind(status.as_db_str())
            .bind(&new.oauth_scopes).bind(&new.oauth_client_profile).bind(auth.user_id).bind(now)
            .fetch_one(&mut *tx).await.map_err(|e| map_name_conflict(e, new.name.as_str()))?;
        insert_audit_tx(
            &mut tx,
            auth.tenant_id,
            Some(auth.user_id),
            Some(new.id.as_uuid()),
            "created",
            now,
        )
        .await?;
        tx.commit().await.map_err(map_sqlx_err)?;
        row.into_record().map_err(McpStoreError::from)
    }

    async fn get_mcp_server(
        &self,
        auth: &AuthContext,
        id: McpServerId,
    ) -> Result<Option<McpServerRecord>, McpStoreError> {
        let row = sqlx::query_as::<_, McpServerRow>(&format!(
            "SELECT {COLUMNS} FROM mcp_servers WHERE tenant_id=$1 AND id=$2"
        ))
        .bind(auth.tenant_id)
        .bind(id.as_uuid())
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        row.map(McpServerRow::into_record)
            .transpose()
            .map_err(McpStoreError::from)
    }

    async fn list_mcp_servers(
        &self,
        auth: &AuthContext,
    ) -> Result<Vec<McpServerRecord>, McpStoreError> {
        let rows = sqlx::query_as::<_, McpServerRow>(&format!(
            "SELECT {COLUMNS} FROM mcp_servers WHERE tenant_id=$1 ORDER BY name"
        ))
        .bind(auth.tenant_id)
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        rows.into_iter()
            .map(|r| r.into_record().map_err(McpStoreError::from))
            .collect()
    }

    async fn patch_mcp_server(
        &self,
        auth: &AuthContext,
        id: McpServerId,
        patch: &McpServerPatch,
        now: DateTime<Utc>,
    ) -> Result<McpServerRecord, McpStoreError> {
        auth.require_admin("updating MCP servers")?;
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;
        let cur = sqlx::query_as::<_, McpServerRow>(&format!(
            "SELECT {COLUMNS} FROM mcp_servers WHERE tenant_id=$1 AND id=$2 FOR UPDATE"
        ))
        .bind(auth.tenant_id)
        .bind(id.as_uuid())
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx_err)?
        .ok_or(McpStoreError::McpServerNotFound(id.as_uuid()))?;
        let current = cur.into_record()?;
        // Only an actual change resets OAuth (same-value patch is a no-op for tokens).
        let resets = (patch
            .endpoint_url
            .as_ref()
            .is_some_and(|v| v != &current.endpoint_url))
            || (patch.transport.is_some_and(|v| v != current.transport))
            || (patch
                .oauth_client_profile
                .as_ref()
                .is_some_and(|v| v != &current.oauth_client_profile));
        let name = patch.name.as_ref().unwrap_or(&current.name);
        let endpoint = patch.endpoint_url.as_ref().unwrap_or(&current.endpoint_url);
        let transport = patch.transport.unwrap_or(current.transport);
        let profile = match &patch.oauth_client_profile {
            Some(v) => v.clone(),
            None => current.oauth_client_profile.clone(),
        };
        let scopes = match &patch.oauth_scopes {
            Some(v) => v.clone(),
            None => current.oauth_scopes.clone(),
        };
        let enabled = patch.enabled.unwrap_or(current.enabled);
        let action = if patch.enabled.is_some_and(|e| e != current.enabled) {
            if enabled { "enabled" } else { "disabled" }
        } else {
            "updated"
        };
        let row = if resets {
            let status = match current.auth_mode {
                McpAuthMode::None => McpAuthStatus::NotRequired,
                McpAuthMode::OAuth2 => McpAuthStatus::PendingAuth,
            };
            sqlx::query_as::<_, McpServerRow>(&format!(
                "UPDATE mcp_servers SET name=$3, endpoint_url=$4, transport=$5, oauth_client_profile=$6, oauth_scopes=$7, enabled=$8, \
                 secret_encrypted=NULL, key_id=NULL, token_expires_at=NULL, has_refresh_token=false, last_auth_error=NULL, \
                 oauth_config_json='{{}}'::jsonb, \
                 refresh_lease_until=NULL, token_generation=token_generation+1, oauth_config_generation=oauth_config_generation+1, auth_status=$9, connected_by_user_id=NULL, connected_at=NULL, updated_at=$10 \
                 WHERE tenant_id=$1 AND id=$2 RETURNING {COLUMNS}"))
                .bind(auth.tenant_id).bind(id.as_uuid()).bind(name.as_str()).bind(endpoint.as_str()).bind(transport.as_db_str())
                .bind(&profile).bind(&scopes).bind(enabled).bind(status.as_db_str()).bind(now)
                .fetch_one(&mut *tx).await.map_err(|e| map_name_conflict(e, name.as_str()))?
        } else {
            sqlx::query_as::<_, McpServerRow>(&format!(
                "UPDATE mcp_servers SET name=$3, endpoint_url=$4, transport=$5, oauth_client_profile=$6, oauth_scopes=$7, enabled=$8, updated_at=$9 \
                 WHERE tenant_id=$1 AND id=$2 RETURNING {COLUMNS}"))
                .bind(auth.tenant_id).bind(id.as_uuid()).bind(name.as_str()).bind(endpoint.as_str()).bind(transport.as_db_str())
                .bind(&profile).bind(&scopes).bind(enabled).bind(now)
                .fetch_one(&mut *tx).await.map_err(|e| map_name_conflict(e, name.as_str()))?
        };
        insert_audit_tx(
            &mut tx,
            auth.tenant_id,
            Some(auth.user_id),
            Some(id.as_uuid()),
            action,
            now,
        )
        .await?;
        tx.commit().await.map_err(map_sqlx_err)?;
        row.into_record().map_err(McpStoreError::from)
    }

    async fn delete_mcp_server(
        &self,
        auth: &AuthContext,
        id: McpServerId,
        now: DateTime<Utc>,
    ) -> Result<bool, McpStoreError> {
        auth.require_admin("deleting MCP servers")?;
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;
        let res = sqlx::query("DELETE FROM mcp_servers WHERE tenant_id=$1 AND id=$2")
            .bind(auth.tenant_id)
            .bind(id.as_uuid())
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx_err)?;
        if res.rows_affected() == 0 {
            return Ok(false);
        }
        insert_audit_tx(
            &mut tx,
            auth.tenant_id,
            Some(auth.user_id),
            Some(id.as_uuid()),
            "deleted",
            now,
        )
        .await?;
        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(true)
    }

    async fn clear_mcp_oauth_tokens(
        &self,
        auth: &AuthContext,
        id: McpServerId,
        now: DateTime<Utc>,
    ) -> Result<(), McpStoreError> {
        auth.require_admin("clearing MCP OAuth tokens")?;
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;
        let res = sqlx::query(
            "UPDATE mcp_servers SET secret_encrypted=NULL, key_id=NULL, token_expires_at=NULL, has_refresh_token=false, \
             last_auth_error=NULL, oauth_config_json='{}'::jsonb, refresh_lease_until=NULL, token_generation=token_generation+1, \
             auth_status=CASE WHEN auth_mode='oauth2' THEN 'pending_auth' ELSE 'not_required' END, \
             connected_by_user_id=NULL, connected_at=NULL, updated_at=$3 WHERE tenant_id=$1 AND id=$2")
            .bind(auth.tenant_id).bind(id.as_uuid()).bind(now).execute(&mut *tx).await.map_err(map_sqlx_err)?;
        if res.rows_affected() == 0 {
            return Err(McpStoreError::McpServerNotFound(id.as_uuid()));
        }
        insert_audit_tx(
            &mut tx,
            auth.tenant_id,
            Some(auth.user_id),
            Some(id.as_uuid()),
            "oauth_disconnected",
            now,
        )
        .await?;
        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(())
    }

    async fn list_workflow_mcp_bindings(
        &self,
        auth: &AuthContext,
        workflow_id: Uuid,
    ) -> Result<Vec<WorkflowMcpBinding>, McpStoreError> {
        ensure_workflow_exists(
            &self.pool,
            auth.tenant_id,
            WorkflowId::from_uuid(workflow_id),
        )
        .await?;
        let rows = sqlx::query_as::<_, BindingRow>(BINDING_SQL)
            .bind(auth.tenant_id)
            .bind(workflow_id)
            .fetch_all(&self.pool)
            .await
            .map_err(map_sqlx_err)?;
        rows.into_iter().map(binding).collect()
    }

    async fn bind_workflow_mcp_server(
        &self,
        auth: &AuthContext,
        workflow_id: Uuid,
        mcp_server_id: McpServerId,
        allowed_tools: Option<Vec<String>>,
        now: DateTime<Utc>,
    ) -> Result<WorkflowMcpBinding, McpStoreError> {
        auth.require_admin("binding MCP servers to workflows")?;
        validate_binding_ceiling(allowed_tools.as_deref())?;
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;
        lock_workflow_tx(&mut tx, auth.tenant_id, WorkflowId::from_uuid(workflow_id)).await?;
        let already_bound: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM workflow_mcp_servers WHERE tenant_id=$1 AND workflow_id=$2 AND mcp_server_id=$3)",
        )
        .bind(auth.tenant_id)
        .bind(workflow_id)
        .bind(mcp_server_id.as_uuid())
        .fetch_one(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;
        if !already_bound {
            let count: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM workflow_mcp_servers WHERE tenant_id=$1 AND workflow_id=$2",
            )
            .bind(auth.tenant_id)
            .bind(workflow_id)
            .fetch_one(&mut *tx)
            .await
            .map_err(map_sqlx_err)?;
            if count >= i64::try_from(MAX_MCP_SERVERS_PER_SET).unwrap_or(i64::MAX) {
                return Err(McpStoreError::InvalidMcpServer {
                    reason: format!("too many MCP bindings (max {MAX_MCP_SERVERS_PER_SET})"),
                });
            }
        }
        // `FOR KEY SHARE` blocks a concurrent delete of the server
        // until this transaction commits, so the binding insert below
        // cannot fail with a raw FK violation against a just-deleted row.
        let name: String = sqlx::query_scalar(
            "SELECT name FROM mcp_servers WHERE tenant_id=$1 AND id=$2 FOR KEY SHARE",
        )
        .bind(auth.tenant_id)
        .bind(mcp_server_id.as_uuid())
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx_err)?
        .ok_or(McpStoreError::McpServerNotFound(mcp_server_id.as_uuid()))?;
        sqlx::query("INSERT INTO workflow_mcp_servers (tenant_id, workflow_id, mcp_server_id, allowed_tools_json, created_by_user_id, created_at) VALUES ($1,$2,$3,$4,$5,$6) \
                     ON CONFLICT (tenant_id, workflow_id, mcp_server_id) DO UPDATE SET allowed_tools_json=EXCLUDED.allowed_tools_json, created_by_user_id=EXCLUDED.created_by_user_id, created_at=EXCLUDED.created_at")
            .bind(auth.tenant_id).bind(workflow_id).bind(mcp_server_id.as_uuid()).bind(tools_json(allowed_tools.as_deref())?).bind(auth.user_id).bind(now)
            .execute(&mut *tx).await.map_err(map_sqlx_err)?;
        insert_audit_tx(
            &mut tx,
            auth.tenant_id,
            Some(auth.user_id),
            Some(mcp_server_id.as_uuid()),
            "bound",
            now,
        )
        .await?;
        notify_workflow(&mut tx, auth.tenant_id, workflow_id).await?;
        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(WorkflowMcpBinding {
            workflow_id,
            mcp_server_id,
            name,
            allowed_tools,
        })
    }

    async fn unbind_workflow_mcp_server(
        &self,
        auth: &AuthContext,
        workflow_id: Uuid,
        mcp_server_id: McpServerId,
        now: DateTime<Utc>,
    ) -> Result<bool, McpStoreError> {
        auth.require_admin("unbinding MCP servers from workflows")?;
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;
        lock_workflow_tx(&mut tx, auth.tenant_id, WorkflowId::from_uuid(workflow_id)).await?;
        let res = sqlx::query("DELETE FROM workflow_mcp_servers WHERE tenant_id=$1 AND workflow_id=$2 AND mcp_server_id=$3")
            .bind(auth.tenant_id).bind(workflow_id).bind(mcp_server_id.as_uuid()).execute(&mut *tx).await.map_err(map_sqlx_err)?;
        if res.rows_affected() == 0 {
            return Ok(false);
        }
        insert_audit_tx(
            &mut tx,
            auth.tenant_id,
            Some(auth.user_id),
            Some(mcp_server_id.as_uuid()),
            "unbound",
            now,
        )
        .await?;
        notify_workflow(&mut tx, auth.tenant_id, workflow_id).await?;
        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(true)
    }

    async fn replace_workflow_mcp_bindings(
        &self,
        auth: &AuthContext,
        workflow_id: Uuid,
        bindings: &[WorkflowMcpBinding],
        now: DateTime<Utc>,
    ) -> Result<Vec<WorkflowMcpBinding>, McpStoreError> {
        auth.require_admin("binding MCP servers to workflows")?;
        for b in bindings {
            validate_binding_ceiling(b.allowed_tools.as_deref())?;
            if b.workflow_id != workflow_id {
                return Err(McpStoreError::InvalidMcpServer {
                    reason: format!(
                        "binding workflow {} does not match {workflow_id}",
                        b.workflow_id
                    ),
                });
            }
        }
        let mut seen = std::collections::HashSet::new();
        for b in bindings {
            if !seen.insert(b.mcp_server_id.as_uuid()) {
                return Err(McpStoreError::InvalidMcpServer {
                    reason: format!("duplicate MCP server binding {}", b.mcp_server_id),
                });
            }
        }
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;
        lock_workflow_tx(&mut tx, auth.tenant_id, WorkflowId::from_uuid(workflow_id)).await?;
        // Lock every referenced server `FOR KEY SHARE` in id order
        // before any binding write: blocks concurrent deletes of the
        // servers until commit (so the re-inserts cannot hit a raw FK
        // violation) and keeps the lock order consistent with the
        // delete-then-cascade path, so replace cannot deadlock it.
        let mut server_ids: Vec<Uuid> =
            bindings.iter().map(|b| b.mcp_server_id.as_uuid()).collect();
        server_ids.sort_unstable();
        for server_id in &server_ids {
            sqlx::query("SELECT id FROM mcp_servers WHERE tenant_id=$1 AND id=$2 FOR KEY SHARE")
                .bind(auth.tenant_id)
                .bind(server_id)
                .execute(&mut *tx)
                .await
                .map_err(map_sqlx_err)?;
        }
        // Validate all servers exist before any write (no partial write).
        let mut names = Vec::with_capacity(bindings.len());
        for b in bindings {
            let name: String =
                sqlx::query_scalar("SELECT name FROM mcp_servers WHERE tenant_id=$1 AND id=$2")
                    .bind(auth.tenant_id)
                    .bind(b.mcp_server_id.as_uuid())
                    .fetch_optional(&mut *tx)
                    .await
                    .map_err(map_sqlx_err)?
                    .ok_or(McpStoreError::McpServerNotFound(b.mcp_server_id.as_uuid()))?;
            names.push(name);
        }
        sqlx::query("DELETE FROM workflow_mcp_servers WHERE tenant_id=$1 AND workflow_id=$2")
            .bind(auth.tenant_id)
            .bind(workflow_id)
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx_err)?;
        for b in bindings {
            sqlx::query("INSERT INTO workflow_mcp_servers (tenant_id, workflow_id, mcp_server_id, allowed_tools_json, created_by_user_id, created_at) VALUES ($1,$2,$3,$4,$5,$6)")
                .bind(auth.tenant_id).bind(workflow_id).bind(b.mcp_server_id.as_uuid()).bind(tools_json(b.allowed_tools.as_deref())?).bind(auth.user_id).bind(now)
                .execute(&mut *tx).await.map_err(map_sqlx_err)?;
        }
        insert_audit_tx(
            &mut tx,
            auth.tenant_id,
            Some(auth.user_id),
            None,
            "bindings_replaced",
            now,
        )
        .await?;
        notify_workflow(&mut tx, auth.tenant_id, workflow_id).await?;
        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(bindings
            .iter()
            .cloned()
            .zip(names)
            .map(|(mut b, name)| {
                b.name = name;
                b
            })
            .collect())
    }
}

fn map_name_conflict(e: sqlx::Error, name: &str) -> McpStoreError {
    if is_unique_violation(&e, None) {
        McpStoreError::McpServerNameConflict {
            name: name.to_owned(),
        }
    } else {
        map_sqlx_err(e).into()
    }
}
