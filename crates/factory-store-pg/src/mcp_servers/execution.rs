use std::str::FromStr;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use factory_core::error::{McpStoreError, RunStoreError, SharedStoreError};
use factory_core::identity::AuthContext;
use factory_core::ids::{AttemptId, McpServerId, RunId};
use factory_core::mcp::{
    McpAuthMode, McpExecutionStore, McpServerRecord, ResolvedMcpServerRef,
    RunMcpServerSnapshotEntry, effective_step_allowed_tools,
};
use factory_core::ports::LeaseFence;
use factory_dsl::{OmpYoloAction, StateDef, TaskAction, WorkflowDef};
use sqlx::{FromRow, Postgres, Transaction};
use uuid::Uuid;

use crate::PgStore;
use crate::db::{decode_json, map_sqlx_err};
use crate::fence::{fence_task_tx, require_running_attempt};

use super::{COLUMNS, McpServerRow};

#[async_trait]
impl McpExecutionStore for PgStore {
    async fn load_run_mcp_servers(
        &self,
        tenant_id: Uuid,
        run_id: RunId,
    ) -> Result<Vec<RunMcpServerSnapshotEntry>, McpStoreError> {
        #[derive(FromRow)]
        struct Row {
            mcp_server_id: Uuid,
            name: String,
            transport: String,
            endpoint_url: String,
            auth_mode: String,
            connected_by_user_id: Option<Uuid>,
            oauth_client_id: Option<String>,
            oauth_resource: Option<String>,
            binding_allowed_tools_json: Option<serde_json::Value>,
        }
        let rows = sqlx::query_as::<_, Row>(
            "SELECT mcp_server_id, name, transport, endpoint_url, auth_mode, connected_by_user_id, oauth_client_id, oauth_resource, binding_allowed_tools_json FROM run_mcp_servers WHERE tenant_id=$1 AND run_id=$2 ORDER BY name")
            .bind(tenant_id).bind(run_id.as_uuid()).fetch_all(&self.pool).await.map_err(map_sqlx_err)?;
        rows.into_iter()
            .map(|r| {
                Ok(RunMcpServerSnapshotEntry {
                    mcp_server_id: McpServerId::from_uuid(r.mcp_server_id),
                    name: r.name,
                    transport: factory_core::mcp::McpTransport::from_str(r.transport.as_str())
                        .map_err(SharedStoreError::from)?,
                    endpoint_url: factory_core::mcp::McpEndpointUrl::parse(&r.endpoint_url)
                        .map_err(|e| McpStoreError::InvalidMcpServer {
                            reason: e.to_string(),
                        })?,
                    auth_mode: McpAuthMode::from_str(r.auth_mode.as_str())
                        .map_err(SharedStoreError::from)?,
                    connected_by_user_id: r.connected_by_user_id,
                    oauth_client_id: r.oauth_client_id,
                    oauth_resource: r.oauth_resource,
                    binding_allowed_tools: super::parse_tools_opt(
                        r.binding_allowed_tools_json.as_ref(),
                    )?,
                })
            })
            .collect()
    }

    async fn load_execution_mcp_server(
        &self,
        tenant_id: Uuid,
        mcp_server_id: McpServerId,
    ) -> Result<Option<McpServerRecord>, McpStoreError> {
        let row = sqlx::query_as::<_, McpServerRow>(&format!(
            "SELECT {COLUMNS} FROM mcp_servers WHERE tenant_id=$1 AND id=$2"
        ))
        .bind(tenant_id)
        .bind(mcp_server_id.as_uuid())
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        row.map(McpServerRow::into_record)
            .transpose()
            .map_err(McpStoreError::from)
    }

    async fn try_claim_oauth_refresh_lease(
        &self,
        tenant_id: Uuid,
        mcp_server_id: McpServerId,
        expected_generation: i64,
        lease_ttl_secs: i64,
    ) -> Result<Option<DateTime<Utc>>, McpStoreError> {
        let lease: Option<DateTime<Utc>> = sqlx::query_scalar(
            "UPDATE mcp_servers SET refresh_lease_until = NOW() + ($4 * INTERVAL '1 second') \
             WHERE tenant_id=$1 AND id=$2 AND enabled=true AND secret_encrypted IS NOT NULL \
               AND token_generation=$3 AND (refresh_lease_until IS NULL OR refresh_lease_until <= NOW()) \
             RETURNING refresh_lease_until")
            .bind(tenant_id).bind(mcp_server_id.as_uuid()).bind(expected_generation).bind(lease_ttl_secs)
            .fetch_optional(&self.pool).await.map_err(map_sqlx_err)?;
        Ok(lease)
    }

    #[allow(clippy::too_many_arguments)]
    async fn commit_refreshed_oauth_tokens(
        &self,
        tenant_id: Uuid,
        mcp_server_id: McpServerId,
        expected_generation: i64,
        expected_lease_until: DateTime<Utc>,
        secret_encrypted: Vec<u8>,
        key_id: String,
        token_expires_at: Option<DateTime<Utc>>,
        has_refresh_token: bool,
    ) -> Result<bool, McpStoreError> {
        let res = sqlx::query(
            "UPDATE mcp_servers SET secret_encrypted=$5, key_id=$6, token_expires_at=$7, has_refresh_token=$8, \
             last_auth_error=NULL, refresh_lease_until=NULL, token_generation=token_generation+1, auth_status='connected', updated_at=NOW() \
             WHERE tenant_id=$1 AND id=$2 AND token_generation=$3 AND refresh_lease_until=$4")
            .bind(tenant_id).bind(mcp_server_id.as_uuid()).bind(expected_generation).bind(expected_lease_until)
            .bind(&secret_encrypted).bind(&key_id).bind(token_expires_at).bind(has_refresh_token)
            .execute(&self.pool).await.map_err(map_sqlx_err)?;
        Ok(res.rows_affected() == 1)
    }

    async fn record_oauth_refresh_failure(
        &self,
        tenant_id: Uuid,
        mcp_server_id: McpServerId,
        expected_generation: i64,
        expected_lease_until: DateTime<Utc>,
        error_summary: String,
    ) -> Result<bool, McpStoreError> {
        let res = sqlx::query(
            "UPDATE mcp_servers SET last_auth_error=$5, auth_status='refresh_failed', refresh_lease_until=NULL, updated_at=NOW() \
             WHERE tenant_id=$1 AND id=$2 AND token_generation=$3 AND refresh_lease_until=$4")
            .bind(tenant_id).bind(mcp_server_id.as_uuid()).bind(expected_generation).bind(expected_lease_until).bind(&error_summary)
            .execute(&self.pool).await.map_err(map_sqlx_err)?;
        Ok(res.rows_affected() == 1)
    }

    async fn release_oauth_refresh_lease(
        &self,
        tenant_id: Uuid,
        mcp_server_id: McpServerId,
        expected_generation: i64,
        expected_lease_until: DateTime<Utc>,
    ) -> Result<bool, McpStoreError> {
        let res = sqlx::query(
            "UPDATE mcp_servers SET refresh_lease_until=NULL \
             WHERE tenant_id=$1 AND id=$2 AND token_generation=$3 AND refresh_lease_until=$4",
        )
        .bind(tenant_id)
        .bind(mcp_server_id.as_uuid())
        .bind(expected_generation)
        .bind(expected_lease_until)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        Ok(res.rows_affected() == 1)
    }
}

#[derive(FromRow)]
struct BoundRow {
    mcp_server_id: Uuid,
    name: String,
    transport: String,
    endpoint_url: String,
    auth_mode: String,
    has_secret: bool,
    enabled: bool,
    connected_by_user_id: Option<Uuid>,
    oauth_config_json: serde_json::Value,
    allowed_tools_json: Option<serde_json::Value>,
}

impl BoundRow {
    fn check_connected(&self) -> Result<(), McpStoreError> {
        if !self.enabled {
            return Err(McpStoreError::InvalidMcpServer {
                reason: format!("MCP server `{}` is disabled", self.name),
            });
        }
        if self.auth_mode == "oauth2" && !self.has_secret {
            return Err(McpStoreError::McpServerNotConnected(self.mcp_server_id));
        }
        Ok(())
    }
    async fn insert_snapshot(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        tenant_id: Uuid,
        run_id: Uuid,
        now: DateTime<Utc>,
    ) -> Result<(), SharedStoreError> {
        let meta: Option<factory_core::mcp::McpOAuthMetadata> = if self
            .oauth_config_json
            .as_object()
            .is_some_and(serde_json::Map::is_empty)
        {
            None
        } else {
            Some(decode_json(
                self.oauth_config_json.clone(),
                "mcp_servers",
                "oauth_config_json",
            )?)
        };
        sqlx::query("INSERT INTO run_mcp_servers (tenant_id, run_id, mcp_server_id, name, transport, endpoint_url, auth_mode, connected_by_user_id, oauth_client_id, oauth_resource, binding_allowed_tools_json, created_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12) ON CONFLICT (tenant_id, run_id, mcp_server_id) DO NOTHING")
            .bind(tenant_id).bind(run_id).bind(self.mcp_server_id).bind(&self.name).bind(&self.transport)
            .bind(&self.endpoint_url).bind(&self.auth_mode).bind(self.connected_by_user_id)
            .bind(meta.as_ref().and_then(|m| m.client_id.clone())).bind(meta.as_ref().and_then(|m| m.resource.clone()))
            .bind(&self.allowed_tools_json).bind(now)
            .execute(&mut **tx).await.map_err(map_sqlx_err)?;
        Ok(())
    }
}

fn collect_refs(workflow: &WorkflowDef) -> Vec<(String, Option<Vec<String>>)> {
    let mut out = Vec::new();
    for state in workflow.states.values() {
        let StateDef::Task(task) = state else {
            continue;
        };
        let TaskAction::OmpYolo(OmpYoloAction { mcp_servers, .. }) = &task.action else {
            continue;
        };
        for r in mcp_servers {
            out.push((
                r.name().to_owned(),
                r.allowed_tools().map(<[String]>::to_vec),
            ));
        }
    }
    out
}

pub(crate) struct RunMcpSnapshotParams<'a> {
    pub tenant_id: Uuid,
    pub caller: Option<&'a AuthContext>,
    pub workflow_id: Option<Uuid>,
    pub workflow: &'a WorkflowDef,
    pub run_id: Uuid,
    pub mcp_server_ids: &'a [Uuid],
    pub now: DateTime<Utc>,
}

impl PgStore {
    /// Resolves MCP refs and inserts `run_mcp_servers` snapshots in caller's tx.
    pub(crate) async fn resolve_and_snapshot_run_mcp_servers_tx(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        params: &RunMcpSnapshotParams<'_>,
    ) -> Result<(), McpStoreError> {
        let RunMcpSnapshotParams {
            tenant_id,
            caller,
            workflow_id,
            workflow,
            run_id,
            mcp_server_ids,
            now,
        } = *params;
        let refs = collect_refs(workflow);
        let is_saved = workflow_id.is_some();
        if refs.is_empty() && mcp_server_ids.is_empty() {
            return Ok(());
        }
        // Inline attachments (and any explicit ids on saved runs) are admin-gated.
        if !mcp_server_ids.is_empty() || !is_saved {
            match caller {
                Some(auth) => auth.require_admin("attaching MCP servers to inline runs")?,
                None => {
                    return Err(McpStoreError::Forbidden {
                        reason: "system-originated runs cannot attach inline MCP servers"
                            .to_owned(),
                    });
                }
            }
        }
        let bound_rows = match workflow_id {
            Some(wf_id) if !refs.is_empty() => {
                sqlx::query_as::<_, BoundRow>(
                    "SELECT s.id AS mcp_server_id, s.name, s.transport, s.endpoint_url, s.auth_mode, s.secret_encrypted IS NOT NULL AS has_secret, s.enabled, s.connected_by_user_id, s.oauth_config_json, b.allowed_tools_json \
                     FROM workflow_mcp_servers b JOIN mcp_servers s ON s.tenant_id=b.tenant_id AND s.id=b.mcp_server_id \
                     WHERE b.tenant_id=$1 AND b.workflow_id=$2 FOR SHARE OF s")
                    .bind(tenant_id).bind(wf_id).fetch_all(&mut **tx).await.map_err(map_sqlx_err)?
            }
            Some(_) | None => Vec::new(),
        };
        let mut snapshots: Vec<&BoundRow> = Vec::new();
        if is_saved {
            for (name, step_tools) in &refs {
                let Some(bound) = bound_rows.iter().find(|r| &r.name == name) else {
                    return Err(McpStoreError::InvalidMcpServer {
                        reason: format!("MCP server `{name}` is not bound to this workflow"),
                    });
                };
                bound.check_connected()?;
                let ceiling = super::parse_tools_opt(bound.allowed_tools_json.as_ref())?;
                effective_step_allowed_tools(ceiling.as_deref(), step_tools.as_deref()).map_err(
                    |e| {
                        // Single-variant extraction instead of a wildcard match arm.
                        if let factory_core::mcp::McpValidationError::ToolOutsideBindingCeiling(t) =
                            &e
                        {
                            McpStoreError::McpToolOutsideBindingCeiling { tool: t.clone() }
                        } else {
                            McpStoreError::InvalidMcpServer {
                                reason: e.to_string(),
                            }
                        }
                    },
                )?;
                if !snapshots
                    .iter()
                    .any(|s| s.mcp_server_id == bound.mcp_server_id)
                {
                    snapshots.push(bound);
                }
            }
        }
        // Explicitly attached servers, loaded FOR SHARE.
        let attached_rows = if mcp_server_ids.is_empty() {
            Vec::new()
        } else {
            sqlx::query_as::<_, BoundRow>(
                "SELECT s.id AS mcp_server_id, s.name, s.transport, s.endpoint_url, s.auth_mode, s.secret_encrypted IS NOT NULL AS has_secret, s.enabled, s.connected_by_user_id, s.oauth_config_json, NULL::jsonb AS allowed_tools_json \
                 FROM mcp_servers s WHERE s.tenant_id=$1 AND s.id = ANY($2) FOR SHARE OF s")
                .bind(tenant_id).bind(mcp_server_ids).fetch_all(&mut **tx).await.map_err(map_sqlx_err)?
        };
        for id in mcp_server_ids {
            let Some(row) = attached_rows.iter().find(|r| &r.mcp_server_id == id) else {
                return Err(McpStoreError::McpServerNotFound(*id));
            };
            row.check_connected()?;
            if !snapshots.iter().any(|s| s.mcp_server_id == *id) {
                snapshots.push(row);
            }
        }
        // Inline runs have no bindings: every referenced name must be attached.
        if !is_saved
            && let Some((name, _)) = refs
                .iter()
                .find(|(name, _)| !attached_rows.iter().any(|r| &r.name == name))
        {
            return Err(McpStoreError::InvalidMcpServer {
                reason: format!("MCP server `{name}` is not in mcp_server_ids for this inline run"),
            });
        }
        for s in &snapshots {
            s.insert_snapshot(tx, tenant_id, run_id, now).await?;
        }
        Ok(())
    }

    pub(crate) async fn record_attempt_mcp_servers_inner(
        &self,
        attempt_id: AttemptId,
        fence: &LeaseFence,
        servers: &[ResolvedMcpServerRef],
    ) -> Result<(), RunStoreError> {
        let task_id = fence.task_id;
        let lease_owner = &fence.lease_owner;
        let lease_epoch = fence.lease_epoch;
        let json = serde_json::to_value(servers).map_err(|e| RunStoreError::Backend {
            message: format!("attempt mcp servers serialize failed: {e}"),
            source: Some(Box::new(e)),
        })?;
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;
        fence_task_tx(&mut tx, task_id, lease_owner, lease_epoch).await?;
        let res = sqlx::query(
            "UPDATE task_attempts SET mcp_servers_json = $1 \
             WHERE id = $2 AND task_id = $3 AND status = 'running'",
        )
        .bind(json)
        .bind(attempt_id.as_uuid())
        .bind(task_id.as_uuid())
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;
        require_running_attempt(res.rows_affected(), task_id, lease_epoch)?;
        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(())
    }
}
