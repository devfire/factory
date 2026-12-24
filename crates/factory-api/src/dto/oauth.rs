//! Wire DTO for starting an outbound OAuth authorization.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

/// Where to send the person to approve a connection.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct OAuthAuthorizationResponse {
    /// Open in a browser signed in to Factory as the same user and tenant.
    pub authorize_url: String,
    /// When the link stops working.
    pub expires_at: DateTime<Utc>,
}
