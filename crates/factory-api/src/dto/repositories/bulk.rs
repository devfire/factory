//! Wire DTOs for bulk repository registration (`POST /v1/repositories/bulk`).

use factory_core::ids::ForgeConnectionId;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use super::{RepositoryResponse, validate_forge_name};
use crate::dto::{ValidationError, schema};

/// Most repositories one bulk request may register.
pub const MAX_BULK_REGISTRATIONS: usize = 100;

/// How one name in a bulk registration ended up.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum BulkCreateOutcomeDto {
    /// Newly registered.
    Registered,
    /// Already registered; a retry of the same request reports this.
    AlreadyRegistered,
    /// Not registered; `error` carries why.
    Failed,
}

/// Per-name result of `POST /v1/repositories/bulk`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct BulkCreateRepositoryResult {
    /// The requested repository name.
    pub name: String,
    /// How this name ended up.
    pub outcome: BulkCreateOutcomeDto,
    /// The registered repository, when it is registered.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub repository: Option<RepositoryResponse>,
    /// Why registration failed, when it did.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Response body for `POST /v1/repositories/bulk`: one result per
/// requested name, in request order.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct BulkCreateRepositoriesResponse {
    pub results: Vec<BulkCreateRepositoryResult>,
}

/// Request body for `POST /v1/repositories/bulk`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct BulkCreateRepositoriesRequest {
    pub connection_id: Uuid,
    /// Repository names within the connection's account.
    #[schema(schema_with = schema::forge_names)]
    pub names: Vec<String>,
}

impl BulkCreateRepositoriesRequest {
    /// Splits the request into its target and validated names.
    ///
    /// # Errors
    ///
    /// Returns [`ValidationError`] for an empty or oversized list, or an
    /// invalid name.
    pub fn into_parts(self) -> Result<(ForgeConnectionId, Vec<String>), ValidationError> {
        if self.names.is_empty() || self.names.len() > MAX_BULK_REGISTRATIONS {
            return Err(ValidationError::Invalid(format!(
                "names must hold 1..={MAX_BULK_REGISTRATIONS} entries"
            )));
        }
        for name in &self.names {
            validate_forge_name(name, "names")?;
        }
        Ok((ForgeConnectionId::from_uuid(self.connection_id), self.names))
    }
}
