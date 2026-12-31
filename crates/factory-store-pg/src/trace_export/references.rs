//! The names workflows use for trace destinations (#561).
//!
//! A writer of names locks the destinations `FOR SHARE`, and a delete locks
//! its destination `FOR NO KEY UPDATE` before looking for references, so
//! neither can miss the other.

use factory_core::error::RunStoreError;
use factory_core::trace::TraceDestinationError;
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use super::destinations::store_error;
use crate::db::map_sqlx_err;

/// Most referencing workflows one refusal lists.
const LISTED_WORKFLOWS: usize = 10;

/// The destinations a definition names. The caller has validated the YAML.
pub(crate) fn named_destinations(workflow_yaml: &str) -> Result<Vec<String>, RunStoreError> {
    factory_dsl::parse_str(workflow_yaml)
        .map(|def| def.trace_destinations)
        .map_err(|error| RunStoreError::InvalidData {
            message: format!("workflow YAML does not parse: {error}"),
        })
}

/// Refuses names that no destination of the tenant has, and keeps the others
/// from being deleted until `tx` ends.
pub(crate) async fn require_destinations_tx(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: Uuid,
    names: &[String],
) -> Result<(), RunStoreError> {
    if names.is_empty() {
        return Ok(());
    }
    let held: Vec<String> = sqlx::query_scalar(
        "SELECT name FROM trace_destinations WHERE tenant_id = $1 AND name = ANY($2) FOR SHARE",
    )
    .bind(tenant_id)
    .bind(names)
    .fetch_all(&mut **tx)
    .await
    .map_err(map_sqlx_err)?;
    let missing: Vec<&str> = names
        .iter()
        .filter(|name| !held.contains(name))
        .map(String::as_str)
        .collect();
    if missing.is_empty() {
        return Ok(());
    }
    Err(RunStoreError::UnknownTraceDestinations {
        names: missing.join(", "),
    })
}

/// Refuses to delete a destination that the latest revision of a saved
/// workflow names.
pub(super) async fn require_unreferenced_tx(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: Uuid,
    id: Uuid,
) -> Result<(), TraceDestinationError> {
    let name: String = sqlx::query_scalar(
        "SELECT name FROM trace_destinations WHERE id = $1 AND tenant_id = $2 FOR NO KEY UPDATE",
    )
    .bind(id)
    .bind(tenant_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(store_error)?
    .ok_or(TraceDestinationError::NotFound)?;
    let mut workflows: Vec<String> = sqlx::query_scalar(
        "SELECT w.name FROM workflows w \
         JOIN workflow_revisions v ON v.workflow_id = w.id AND v.revision = w.latest_revision \
         WHERE w.tenant_id = $1 AND w.archived_at IS NULL AND $2 = ANY(v.trace_destinations) \
         ORDER BY w.name LIMIT $3",
    )
    .bind(tenant_id)
    .bind(&name)
    .bind(i64::try_from(LISTED_WORKFLOWS + 1).unwrap_or(i64::MAX))
    .fetch_all(&mut **tx)
    .await
    .map_err(store_error)?;
    if workflows.is_empty() {
        return Ok(());
    }
    let more = workflows.len() > LISTED_WORKFLOWS;
    workflows.truncate(LISTED_WORKFLOWS);
    let mut listed = workflows.join(", ");
    if more {
        listed.push_str(" and others");
    }
    Err(TraceDestinationError::InUse { workflows: listed })
}
