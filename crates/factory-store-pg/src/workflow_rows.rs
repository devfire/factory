use chrono::{DateTime, Utc};
use factory_core::error::{LlmProviderStoreError, McpStoreError, RunStoreError, SharedStoreError};
use factory_core::identity::AuthContext;
use factory_core::ids::{Sha256Hex, WorkflowId};
use factory_core::model::{Workflow, WorkflowLayout, WorkflowRevision, WorkflowRevisionSummary};
use sqlx::{FromRow, Postgres, Transaction};
use uuid::Uuid;

use crate::db::{is_unique_violation, map_sqlx_err};
use crate::trace_export::{named_destinations, require_destinations_tx};

const ACTIVE_NAME_CONSTRAINT: &str = "workflows_name_active_tenant_key";

#[derive(FromRow)]
pub(crate) struct WorkflowRow {
    id: Uuid,
    name: String,
    description: String,
    latest_revision: i32,
    archived_at: Option<DateTime<Utc>>,
    created_by: String,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

impl WorkflowRow {
    pub(crate) fn into_domain(self) -> Result<Workflow, RunStoreError> {
        Ok(Workflow {
            id: WorkflowId::from_uuid(self.id),
            name: self.name,
            description: self.description,
            latest_revision: decode_revision("workflow", self.latest_revision)?,
            archived_at: self.archived_at,
            created_by: self.created_by,
            created_at: self.created_at,
            updated_at: self.updated_at,
        })
    }
}

#[derive(FromRow)]
pub(crate) struct RevisionRow {
    workflow_id: Uuid,
    revision: i32,
    workflow_yaml: String,
    workflow_sha256: String,
    layout_json: Option<serde_json::Value>,
    created_by: String,
    created_at: DateTime<Utc>,
}

impl RevisionRow {
    pub(crate) fn into_domain(self) -> Result<WorkflowRevision, RunStoreError> {
        let layout = self
            .layout_json
            .map(serde_json::from_value::<WorkflowLayout>)
            .transpose()
            .map_err(|e| RunStoreError::Decode {
                entity: "workflow_revision",
                message: format!("invalid layout_json: {e}"),
                source: Some(Box::new(e)),
            })?;
        Ok(WorkflowRevision {
            workflow_id: WorkflowId::from_uuid(self.workflow_id),
            revision: decode_revision("workflow_revision", self.revision)?,
            workflow_yaml: self.workflow_yaml,
            workflow_sha256: Sha256Hex::parse(&self.workflow_sha256)?,
            layout,
            created_by: self.created_by,
            created_at: self.created_at,
        })
    }
}

#[derive(FromRow)]
pub(crate) struct RevisionSummaryRow {
    revision: i32,
    workflow_sha256: String,
    created_by: String,
    created_at: DateTime<Utc>,
}

impl RevisionSummaryRow {
    pub(crate) fn into_domain(self) -> Result<WorkflowRevisionSummary, RunStoreError> {
        Ok(WorkflowRevisionSummary {
            revision: decode_revision("workflow_revision", self.revision)?,
            workflow_sha256: Sha256Hex::parse(&self.workflow_sha256)?,
            created_by: self.created_by,
            created_at: self.created_at,
        })
    }
}

pub(crate) fn decode_revision(entity: &'static str, raw: i32) -> Result<u32, RunStoreError> {
    if raw < 1 {
        return Err(RunStoreError::Decode {
            entity,
            message: format!("invalid revision number: {raw}"),
            source: None,
        });
    }
    u32::try_from(raw).map_err(|_| RunStoreError::Decode {
        entity,
        message: format!("invalid revision number: {raw}"),
        source: None,
    })
}

pub(crate) fn encode_layout(
    layout: Option<&WorkflowLayout>,
) -> Result<Option<serde_json::Value>, RunStoreError> {
    layout
        .map(serde_json::to_value)
        .transpose()
        .map_err(|e| RunStoreError::Backend {
            message: format!("workflow layout serialize failed: {e}"),
            source: Some(Box::new(e)),
        })
}

pub(crate) fn is_active_name_conflict(err: &sqlx::Error) -> bool {
    is_unique_violation(err, Some(ACTIVE_NAME_CONSTRAINT))
}

pub(crate) struct ResolvedSavedWorkflow {
    pub workflow_id: WorkflowId,
    pub revision: u32,
    pub workflow_name: String,
    pub workflow_yaml: String,
}

/// Resolves a saved workflow reference inside an active transaction, holding a
/// `FOR SHARE` lock on the workflow row so it cannot be archived concurrently
/// while the run is being created.
pub(crate) async fn resolve_saved_workflow_tx(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: Uuid,
    workflow_id: WorkflowId,
    requested_revision: Option<u32>,
) -> Result<ResolvedSavedWorkflow, RunStoreError> {
    let row = sqlx::query_as::<_, (String, i32, Option<DateTime<Utc>>)>(
        "SELECT name, latest_revision, archived_at FROM workflows WHERE id = $1 AND tenant_id = $2 FOR SHARE",
    )
    .bind(workflow_id.as_uuid())
    .bind(tenant_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(map_sqlx_err)?
    .ok_or(RunStoreError::WorkflowNotFound(workflow_id))?;

    let (workflow_name, latest_raw, archived_at) = row;
    if archived_at.is_some() {
        return Err(RunStoreError::WorkflowArchived(workflow_id));
    }
    let latest = decode_revision("workflow", latest_raw)?;
    let revision = requested_revision.unwrap_or(latest);
    let rev_i32 = i32::try_from(revision).map_err(|_| RunStoreError::WorkflowRevisionNotFound {
        workflow_id,
        revision,
    })?;
    if rev_i32 < 1 {
        return Err(RunStoreError::WorkflowRevisionNotFound {
            workflow_id,
            revision,
        });
    }

    let workflow_yaml: String = sqlx::query_scalar(
        "SELECT workflow_yaml FROM workflow_revisions WHERE workflow_id = $1 AND revision = $2 AND tenant_id = $3",
    )
    .bind(workflow_id.as_uuid())
    .bind(rev_i32)
    .bind(tenant_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(map_sqlx_err)?
    .ok_or(RunStoreError::WorkflowRevisionNotFound {
        workflow_id,
        revision,
    })?;

    Ok(ResolvedSavedWorkflow {
        workflow_id,
        revision,
        workflow_name,
        workflow_yaml,
    })
}

/// Narrow error returned by workflow existence and row-lock checks shared across
/// workflow, LLM-binding, and MCP-binding persistence. Every variant maps
/// losslessly into each caller's area error.
pub(crate) enum WorkflowLookupError {
    NotFound(WorkflowId),
    Shared(SharedStoreError),
}

impl From<SharedStoreError> for WorkflowLookupError {
    fn from(err: SharedStoreError) -> Self {
        Self::Shared(err)
    }
}

macro_rules! impl_from_workflow_lookup {
    ($($target:ident),+ $(,)?) => {
        $(
            impl From<WorkflowLookupError> for $target {
                fn from(err: WorkflowLookupError) -> Self {
                    match err {
                        WorkflowLookupError::NotFound(id) => Self::WorkflowNotFound(id),
                        WorkflowLookupError::Shared(shared) => Self::from(shared),
                    }
                }
            }
        )+
    };
}

impl_from_workflow_lookup!(RunStoreError, LlmProviderStoreError, McpStoreError);

pub(crate) async fn ensure_workflow_exists<'e, E: sqlx::PgExecutor<'e>>(
    exec: E,
    tenant_id: Uuid,
    workflow_id: WorkflowId,
) -> Result<(), WorkflowLookupError> {
    let exists: Option<i32> =
        sqlx::query_scalar("SELECT 1 FROM workflows WHERE id = $1 AND tenant_id = $2")
            .bind(workflow_id.as_uuid())
            .bind(tenant_id)
            .fetch_optional(exec)
            .await
            .map_err(map_sqlx_err)?;
    if exists.is_none() {
        return Err(WorkflowLookupError::NotFound(workflow_id));
    }
    Ok(())
}

/// Same existence check, but locks the workflow row `FOR UPDATE` for the
/// caller's transaction. Binding mutations take this first so concurrent
/// bind/replace operations on one workflow serialize instead of racing
/// into unique-violation (`23505`) HTTP 500s or silently displacing each
/// other's bindings.
pub(crate) async fn lock_workflow_tx(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: Uuid,
    workflow_id: WorkflowId,
) -> Result<(), WorkflowLookupError> {
    let exists: Option<i32> =
        sqlx::query_scalar("SELECT 1 FROM workflows WHERE id = $1 AND tenant_id = $2 FOR UPDATE")
            .bind(workflow_id.as_uuid())
            .bind(tenant_id)
            .fetch_optional(&mut **tx)
            .await
            .map_err(map_sqlx_err)?;
    if exists.is_none() {
        return Err(WorkflowLookupError::NotFound(workflow_id));
    }
    Ok(())
}

/// One revision about to be written.
pub(crate) struct NewRevision<'a> {
    pub workflow_id: WorkflowId,
    pub revision: i32,
    pub yaml: &'a str,
    pub sha256: &'a Sha256Hex,
    pub layout: Option<&'a WorkflowLayout>,
}

/// Writes a revision after checking the trace destinations it names.
pub(crate) async fn insert_revision_tx(
    tx: &mut Transaction<'_, Postgres>,
    auth: &AuthContext,
    new: &NewRevision<'_>,
    now: DateTime<Utc>,
) -> Result<(), RunStoreError> {
    let trace_destinations = named_destinations(new.yaml)?;
    require_destinations_tx(tx, auth.tenant_id, &trace_destinations).await?;
    let layout_json = encode_layout(new.layout)?;
    sqlx::query(
        "INSERT INTO workflow_revisions ( \
            tenant_id, created_by_user_id, \
            workflow_id, revision, workflow_yaml, workflow_sha256, layout_json, created_by, \
            created_at, trace_destinations \
         ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
    )
    .bind(auth.tenant_id)
    .bind(auth.user_id)
    .bind(new.workflow_id.as_uuid())
    .bind(new.revision)
    .bind(new.yaml)
    .bind(new.sha256.as_str())
    .bind(layout_json)
    .bind(&auth.login)
    .bind(now)
    .bind(&trace_destinations)
    .execute(&mut **tx)
    .await
    .map_err(map_sqlx_err)?;
    Ok(())
}
