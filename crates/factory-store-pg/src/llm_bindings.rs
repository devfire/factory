//! Workflow bindings + inline-run attachments for LLM providers
//! (issue #52). At-most-one-per-kind is enforced by the `0012` UNIQUE
//! constraints; these helpers translate violations and validate
//! same-tenant references inside the caller's transaction where atomicity
//! matters.

use std::collections::{HashMap, HashSet};

use chrono::{DateTime, Utc};
use factory_core::error::{DomainError, LlmProviderStoreError, RunStoreError, SharedStoreError};
use factory_core::events::ChangeEvent;
use factory_core::identity::AuthContext;
use factory_core::ids::WorkflowId;
use factory_core::llm_provider::{
    LlmProviderBinding, LlmProviderConnection, LlmProviderKind, MAX_LLM_PROVIDER_IDS, audit,
};
use sqlx::{FromRow, Postgres, Transaction};
use uuid::Uuid;

use crate::PgStore;
use crate::db::{map_sqlx_err, notify_change_tx};
use crate::llm_providers::{
    ConnectionRow, PREFIXED_CONNECTION_COLUMNS, insert_audit_tx, parse_llm_kind,
};
use crate::workflow_rows::{ensure_workflow_exists, lock_workflow_tx};

/// Wakes the workflow page's live stream: a binding change alters what it
/// renders, so it is published as a workflow change, not a bare audit row.
async fn notify_workflow(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: Uuid,
    workflow_id: Uuid,
) -> Result<(), LlmProviderStoreError> {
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

async fn connection_kind_tx(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: Uuid,
    llm_provider_id: Uuid,
) -> Result<String, LlmProviderStoreError> {
    // `FOR KEY SHARE` blocks a concurrent delete of the connection
    // until this transaction commits, so the binding insert below
    // cannot fail with a raw FK violation against a just-deleted row.
    sqlx::query_scalar::<_, String>(
        "SELECT kind FROM llm_providers WHERE tenant_id = $1 AND id = $2 FOR KEY SHARE",
    )
    .bind(tenant_id)
    .bind(llm_provider_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(map_sqlx_err)?
    .ok_or(LlmProviderStoreError::LlmProviderNotFound(llm_provider_id))
}

fn kind_conflict(workflow_id: Uuid, kind: &str) -> LlmProviderStoreError {
    LlmProviderStoreError::LlmProviderConflict {
        reason: format!("workflow {workflow_id} already has a `{kind}` LLM provider bound"),
    }
}

#[derive(FromRow)]
struct BindingRow {
    llm_provider_id: Uuid,
    kind: String,
}

#[derive(FromRow)]
struct KindRow {
    id: Uuid,
    kind: String,
    enabled: bool,
}

/// Rejects unbounded id lists before any query: one query + row per id.
fn check_id_count(llm_provider_ids: &[Uuid]) -> Result<(), SharedStoreError> {
    if llm_provider_ids.len() > MAX_LLM_PROVIDER_IDS {
        return Err(SharedStoreError::Domain(DomainError::TooManyLlmProviders {
            count: llm_provider_ids.len(),
            max: MAX_LLM_PROVIDER_IDS,
        }));
    }
    Ok(())
}

/// Pure validation over fetched `KindRow`s: every requested id is present
/// and enabled, kinds are unique. Output preserves input order.
fn validate_conn_rows(
    llm_provider_ids: &[Uuid],
    rows: Vec<KindRow>,
) -> Result<Vec<(Uuid, LlmProviderKind)>, RunStoreError> {
    let by_id: HashMap<Uuid, KindRow> = rows.into_iter().map(|r| (r.id, r)).collect();
    let mut seen_kinds: HashSet<String> = HashSet::new();
    let mut out = Vec::with_capacity(llm_provider_ids.len());
    for id in llm_provider_ids {
        let Some(row) = by_id.get(id).filter(|r| r.enabled) else {
            return Err(RunStoreError::LlmProviderNotFound(*id));
        };
        if !seen_kinds.insert(row.kind.clone()) {
            return Err(RunStoreError::LlmProviderConflict {
                reason: format!("multiple `{}` LLM providers selected", row.kind),
            });
        }
        out.push((*id, parse_llm_kind("llm_providers", &row.kind)?));
    }
    Ok(out)
}

fn into_binding(row: &BindingRow) -> Result<LlmProviderBinding, SharedStoreError> {
    Ok(LlmProviderBinding {
        llm_provider_id: row.llm_provider_id,
        kind: parse_llm_kind("workflow_llm_providers", &row.kind)?,
    })
}

impl PgStore {
    pub(crate) async fn list_workflow_bindings_inner(
        &self,
        auth: &AuthContext,
        workflow_id: Uuid,
    ) -> Result<Vec<LlmProviderBinding>, LlmProviderStoreError> {
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;
        ensure_workflow_exists(&mut *tx, auth.tenant_id, WorkflowId::from_uuid(workflow_id))
            .await?;
        let rows = sqlx::query_as::<_, BindingRow>(
            "SELECT llm_provider_id, kind FROM workflow_llm_providers \
             WHERE tenant_id = $1 AND workflow_id = $2 ORDER BY kind",
        )
        .bind(auth.tenant_id)
        .bind(workflow_id)
        .fetch_all(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;
        tx.rollback().await.map_err(map_sqlx_err)?;
        rows.iter()
            .map(|r| into_binding(r).map_err(Into::into))
            .collect()
    }

    pub(crate) async fn bind_workflow_llm_provider_inner(
        &self,
        auth: &AuthContext,
        workflow_id: Uuid,
        llm_provider_id: Uuid,
        now: DateTime<Utc>,
    ) -> Result<LlmProviderBinding, LlmProviderStoreError> {
        auth.require_admin("binding LLM providers to workflows")?;
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;
        lock_workflow_tx(&mut tx, auth.tenant_id, WorkflowId::from_uuid(workflow_id)).await?;
        let kind = connection_kind_tx(&mut tx, auth.tenant_id, llm_provider_id).await?;
        let existing: Option<Uuid> = sqlx::query_scalar(
            "SELECT llm_provider_id FROM workflow_llm_providers \
             WHERE tenant_id = $1 AND workflow_id = $2 AND kind = $3 \
             FOR UPDATE",
        )
        .bind(auth.tenant_id)
        .bind(workflow_id)
        .bind(&kind)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        match existing {
            Some(prev_id) if prev_id == llm_provider_id => {
                // Already bound to this exact connection: idempotent no-op.
                tx.commit().await.map_err(map_sqlx_err)?;
                return into_binding(&BindingRow {
                    llm_provider_id,
                    kind,
                })
                .map_err(Into::into);
            }
            Some(prev_id) => {
                sqlx::query(
                    "UPDATE workflow_llm_providers \
                     SET llm_provider_id = $4, created_by_user_id = $5, created_at = $6 \
                     WHERE tenant_id = $1 AND workflow_id = $2 AND kind = $3",
                )
                .bind(auth.tenant_id)
                .bind(workflow_id)
                .bind(&kind)
                .bind(llm_provider_id)
                .bind(auth.user_id)
                .bind(now)
                .execute(&mut *tx)
                .await
                .map_err(map_sqlx_err)?;
                insert_audit_tx(
                    &mut tx,
                    auth.tenant_id,
                    auth.user_id,
                    Some(prev_id),
                    audit::UNBOUND,
                    now,
                )
                .await?;
                insert_audit_tx(
                    &mut tx,
                    auth.tenant_id,
                    auth.user_id,
                    Some(llm_provider_id),
                    audit::BOUND,
                    now,
                )
                .await?;
            }
            None => {
                // Plain INSERT, not ON CONFLICT DO UPDATE: the workflow
                // row lock above serializes concurrent binders, so a
                // conflict here means a bug — it must surface as an
                // error, never silently displace a binding without an
                // `unbound` audit row.
                sqlx::query(
                    "INSERT INTO workflow_llm_providers \
                     (tenant_id, workflow_id, llm_provider_id, kind, created_by_user_id, created_at) \
                     VALUES ($1, $2, $3, $4, $5, $6)",
                )
                .bind(auth.tenant_id)
                .bind(workflow_id)
                .bind(llm_provider_id)
                .bind(&kind)
                .bind(auth.user_id)
                .bind(now)
                .execute(&mut *tx)
                .await
                .map_err(map_sqlx_err)?;
                insert_audit_tx(
                    &mut tx,
                    auth.tenant_id,
                    auth.user_id,
                    Some(llm_provider_id),
                    audit::BOUND,
                    now,
                )
                .await?;
            }
        }
        notify_workflow(&mut tx, auth.tenant_id, workflow_id).await?;
        tx.commit().await.map_err(map_sqlx_err)?;
        into_binding(&BindingRow {
            llm_provider_id,
            kind,
        })
        .map_err(Into::into)
    }

    pub(crate) async fn unbind_workflow_llm_provider_inner(
        &self,
        auth: &AuthContext,
        workflow_id: Uuid,
        llm_provider_id: Uuid,
        now: DateTime<Utc>,
    ) -> Result<bool, LlmProviderStoreError> {
        auth.require_admin("unbinding LLM providers from workflows")?;
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;
        lock_workflow_tx(&mut tx, auth.tenant_id, WorkflowId::from_uuid(workflow_id)).await?;
        let deleted = sqlx::query(
            "DELETE FROM workflow_llm_providers \
             WHERE tenant_id = $1 AND workflow_id = $2 AND llm_provider_id = $3",
        )
        .bind(auth.tenant_id)
        .bind(workflow_id)
        .bind(llm_provider_id)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;
        if deleted.rows_affected() == 0 {
            return Ok(false);
        }
        insert_audit_tx(
            &mut tx,
            auth.tenant_id,
            auth.user_id,
            Some(llm_provider_id),
            audit::UNBOUND,
            now,
        )
        .await?;
        notify_workflow(&mut tx, auth.tenant_id, workflow_id).await?;
        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(true)
    }

    pub(crate) async fn replace_workflow_bindings_inner(
        &self,
        auth: &AuthContext,
        workflow_id: Uuid,
        llm_provider_ids: &[Uuid],
        now: DateTime<Utc>,
    ) -> Result<Vec<LlmProviderBinding>, LlmProviderStoreError> {
        auth.require_admin("binding LLM providers to workflows")?;
        check_id_count(llm_provider_ids)?;
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;
        lock_workflow_tx(&mut tx, auth.tenant_id, WorkflowId::from_uuid(workflow_id)).await?;
        // One batched lookup (`= ANY($2)`) instead of N sequential
        // SELECTs; presence + kind-uniqueness validation preserves
        // input order exactly as the per-id loop did.
        // `FOR KEY SHARE`, ordered by id: blocks concurrent deletes of
        // the connections until commit (so the re-inserts cannot hit a
        // raw FK violation) and keeps the lock order consistent with
        // the delete-then-cascade path, so replace cannot deadlock it.
        let rows = sqlx::query_as::<_, KindRow>(
            "SELECT id, kind, enabled FROM llm_providers \
             WHERE tenant_id = $1 AND id = ANY($2) ORDER BY id FOR KEY SHARE",
        )
        .bind(auth.tenant_id)
        .bind(llm_provider_ids)
        .fetch_all(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;
        let by_id: HashMap<Uuid, KindRow> = rows.into_iter().map(|r| (r.id, r)).collect();
        let mut kinds: Vec<(Uuid, String)> = Vec::with_capacity(llm_provider_ids.len());
        let mut seen_kinds: HashSet<String> = HashSet::new();
        for id in llm_provider_ids {
            let Some(row) = by_id.get(id) else {
                return Err(LlmProviderStoreError::LlmProviderNotFound(*id));
            };
            if !seen_kinds.insert(row.kind.clone()) {
                return Err(kind_conflict(workflow_id, &row.kind));
            }
            kinds.push((*id, row.kind.clone()));
        }
        sqlx::query("DELETE FROM workflow_llm_providers WHERE tenant_id = $1 AND workflow_id = $2")
            .bind(auth.tenant_id)
            .bind(workflow_id)
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx_err)?;
        for (id, kind) in &kinds {
            sqlx::query(
                "INSERT INTO workflow_llm_providers \
                 (tenant_id, workflow_id, llm_provider_id, kind, created_by_user_id, created_at) \
                 VALUES ($1, $2, $3, $4, $5, $6)",
            )
            .bind(auth.tenant_id)
            .bind(workflow_id)
            .bind(id)
            .bind(kind)
            .bind(auth.user_id)
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx_err)?;
        }
        insert_audit_tx(
            &mut tx,
            auth.tenant_id,
            auth.user_id,
            None,
            audit::BINDINGS_REPLACED,
            now,
        )
        .await?;
        notify_workflow(&mut tx, auth.tenant_id, workflow_id).await?;
        tx.commit().await.map_err(map_sqlx_err)?;
        kinds
            .into_iter()
            .map(|(llm_provider_id, kind)| {
                into_binding(&BindingRow {
                    llm_provider_id,
                    kind,
                })
                .map_err(Into::into)
            })
            .collect()
    }

    /// Shared validation (also used inside the run-creation transaction):
    /// every id exists in-tenant and is enabled; kinds unique.
    /// Transactional variant used inside the idempotent run-creation
    /// transaction (after the replay lookup, so a deleted/disabled
    /// provider cannot break idempotent retries). `FOR SHARE` holds the
    /// provider rows against concurrent delete/disable until commit, so
    /// the subsequent `run_llm_providers` insert cannot hit a raw FK
    /// `23503` from a concurrent deletion.
    pub(crate) async fn validate_conn_ids_tx(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        tenant_id: Uuid,
        llm_provider_ids: &[Uuid],
    ) -> Result<Vec<(Uuid, LlmProviderKind)>, RunStoreError> {
        check_id_count(llm_provider_ids)?;
        if llm_provider_ids.is_empty() {
            return Ok(Vec::new());
        }
        let rows = sqlx::query_as::<_, KindRow>(
            "SELECT id, kind, enabled FROM llm_providers \
             WHERE tenant_id = $1 AND id = ANY($2) FOR SHARE",
        )
        .bind(tenant_id)
        .bind(llm_provider_ids)
        .fetch_all(&mut **tx)
        .await
        .map_err(map_sqlx_err)?;
        validate_conn_rows(llm_provider_ids, rows)
    }

    /// Inserts pre-validated `run_llm_providers` rows into an existing
    /// transaction (the PG run-creation path calls this so validation +
    /// run + attachment commit atomically).
    pub(crate) async fn insert_run_llm_providers_tx(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        tenant_id: Uuid,
        run_id: Uuid,
        validated: &[(Uuid, LlmProviderKind)],
        now: DateTime<Utc>,
    ) -> Result<(), SharedStoreError> {
        for (llm_provider_id, kind) in validated {
            sqlx::query(
                "INSERT INTO run_llm_providers (tenant_id, run_id, llm_provider_id, kind, created_at) \
                 VALUES ($1, $2, $3, $4, $5)",
            )
            .bind(tenant_id)
            .bind(run_id)
            .bind(llm_provider_id)
            .bind(kind.as_str())
            .bind(now)
            .execute(&mut **tx)
            .await
            .map_err(map_sqlx_err)?;
        }
        Ok(())
    }

    /// Execution-plane load (issue #52 Phase 2): full connection rows from
    /// the run's creation-time snapshot (`run_llm_providers`). Saved-workflow
    /// runs snapshot their bindings at creation, so a later admin rebind
    /// cannot switch an in-flight run's billing. A snapshotted connection
    /// deleted mid-run surfaces as a disabled tombstone (issue #327),
    /// so resolution fails closed instead of billing global env keys.
    /// Runs created before
    /// snapshotting existed (`llm_providers_snapshotted = false`) have no
    /// snapshot and fall back to the workflow's live bindings; snapshotted
    /// runs never fall back — including when the snapshot is empty (a run
    /// created with no bindings) — so an in-flight run cannot silently switch billing
    /// to newly bound providers (issue #83). Tenant-scoped by construction;
    /// callers pass the claimed run's tenant. No caching — workers call
    /// this at every task start.
    pub(crate) async fn load_execution_connections_inner(
        &self,
        tenant_id: Uuid,
        workflow_id: Option<Uuid>,
        run_id: Uuid,
    ) -> Result<Vec<LlmProviderConnection>, LlmProviderStoreError> {
        let snapshot =
            crate::llm_run_snapshot::fetch_run_connections(&self.pool, tenant_id, run_id).await?;
        if !snapshot.is_empty() {
            return Ok(snapshot);
        }
        let snapshotted: Option<bool> = sqlx::query_scalar(
            "SELECT llm_providers_snapshotted FROM workflow_runs \
             WHERE tenant_id = $1 AND id = $2",
        )
        .bind(tenant_id)
        .bind(run_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        if snapshotted.unwrap_or(false) {
            return Ok(Vec::new());
        }
        let Some(workflow_id) = workflow_id else {
            return Ok(Vec::new());
        };
        let rows = sqlx::query_as::<_, ConnectionRow>(&format!(
            "SELECT {PREFIXED_CONNECTION_COLUMNS} FROM llm_providers c \
             JOIN workflow_llm_providers b ON b.llm_provider_id = c.id AND b.tenant_id = c.tenant_id \
             WHERE b.tenant_id = $1 AND b.workflow_id = $2 ORDER BY c.created_at, c.id"
        ))
        .bind(tenant_id)
        .bind(workflow_id)
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        rows.into_iter()
            .map(|row| row.into_connection().map_err(Into::into))
            .collect()
    }
}
