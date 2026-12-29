//! Run LLM-provider snapshot load with deleted-connection tombstones
//! (issue #327), split from `llm_bindings.rs` to keep modules small.

use std::collections::HashMap;

use chrono::{DateTime, Utc};
use factory_core::error::SharedStoreError;
use factory_core::llm_provider::LlmProviderConnection;
use sqlx::FromRow;
use uuid::Uuid;

use crate::db::map_sqlx_err;
use crate::llm_providers::{CONNECTION_COLUMNS, ConnectionRow, parse_llm_kind};

#[derive(FromRow)]
struct RunProviderRow {
    llm_provider_id: Uuid,
    kind: String,
    created_at: DateTime<Utc>,
}

/// Snapshotted connections for a run, plus a disabled tombstone for
/// every snapshotted connection that has since been deleted (issue
/// #327): the snapshot row survives deletion (migration `0036`), so the
/// run still knows it had a binding and credential resolution fails
/// closed instead of billing deployment-global env keys.
pub(crate) async fn fetch_run_connections(
    pool: &sqlx::PgPool,
    tenant_id: Uuid,
    run_id: Uuid,
) -> Result<Vec<LlmProviderConnection>, SharedStoreError> {
    let snapshot = sqlx::query_as::<_, RunProviderRow>(
        "SELECT llm_provider_id, kind, created_at FROM run_llm_providers \
         WHERE tenant_id = $1 AND run_id = $2 ORDER BY created_at, llm_provider_id",
    )
    .bind(tenant_id)
    .bind(run_id)
    .fetch_all(pool)
    .await
    .map_err(map_sqlx_err)?;
    if snapshot.is_empty() {
        return Ok(Vec::new());
    }
    let ids: Vec<Uuid> = snapshot.iter().map(|r| r.llm_provider_id).collect();
    let rows = sqlx::query_as::<_, ConnectionRow>(&format!(
        "SELECT {CONNECTION_COLUMNS} FROM llm_providers \
         WHERE tenant_id = $1 AND id = ANY($2)"
    ))
    .bind(tenant_id)
    .bind(&ids)
    .fetch_all(pool)
    .await
    .map_err(map_sqlx_err)?;
    let mut by_id: HashMap<Uuid, LlmProviderConnection> = HashMap::new();
    for row in rows {
        let conn = row.into_connection()?;
        by_id.insert(conn.id, conn);
    }
    snapshot
        .into_iter()
        .map(|r| {
            Ok(by_id
                .remove(&r.llm_provider_id)
                .unwrap_or(LlmProviderConnection {
                    id: r.llm_provider_id,
                    tenant_id,
                    kind: parse_llm_kind("run_llm_providers", &r.kind)?,
                    display_name: String::new(),
                    key_label: None,
                    account_label: None,
                    config_json: serde_json::json!({}),
                    secret_encrypted: None,
                    key_id: None,
                    provider_expires_at: None,
                    local_expires_at: None,
                    spend_ceiling_micros_usd: None,
                    spent_micros_usd: 0,
                    last_validated_at: None,
                    enabled: false,
                    connected_by_user_id: None,
                    created_by_user_id: None,
                    created_at: r.created_at,
                    updated_at: r.created_at,
                }))
        })
        .collect()
}
