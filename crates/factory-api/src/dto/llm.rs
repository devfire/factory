//! Wire DTOs for LLM provider connection, enrollment, and workflow binding endpoints.

use chrono::{DateTime, Utc};
use factory_core::llm_provider::{
    LlmProviderBinding, LlmProviderConnection, LlmProviderPatch, MAX_LLM_PROVIDER_IDS,
};
use serde::{Deserialize, Deserializer, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::error::ApiError;

/// Longest connection display name accepted.
pub const MAX_DISPLAY_NAME_BYTES: usize = 128;

/// Deserializes `Option<Option<T>>` patch fields so that an explicit JSON
/// `null` means "clear" (`Some(None)`) instead of collapsing to the
/// absent-field outer `None` (the stock derive behavior).
// Serde patch pattern: outer `None` = absent, `Some(None)` = explicit null clear.
#[allow(clippy::option_option)]
fn deserialize_double_option<'de, D, T>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer).map(Some)
}

/// True when any string (key or value) in a JSON document contains a NUL
/// byte. Such strings are persisted as `jsonb`/`text` and would fail in
/// Postgres (`22021`) as HTTP `500`; reject them as `422` at the boundary.
pub fn json_contains_nul(value: &serde_json::Value) -> bool {
    match value {
        serde_json::Value::String(s) => s.contains('\0'),
        serde_json::Value::Array(items) => items.iter().any(json_contains_nul),
        serde_json::Value::Object(map) => map
            .iter()
            .any(|(k, v)| k.contains('\0') || json_contains_nul(v)),
        serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::Number(_) => {
            false
        }
    }
}

/// Metadata view of one connection. Deliberately has no secret fields.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct LlmProviderResponse {
    pub id: Uuid,
    /// Stable pin for workflow revisions (`llm_provider_ref`): `<kind>-<12 hex of id>`.
    /// Authorization never comes from the ref; tenant scope comes from auth + composite FKs.
    pub provider_ref: String,
    pub tenant_id: Uuid,
    #[schema(
        min_length = 1,
        max_length = 64,
        pattern = "^[a-z0-9][a-z0-9_-]{0,63}$"
    )]
    pub kind: String,
    pub display_name: String,
    pub key_label: Option<String>,
    pub account_label: Option<String>,
    /// Non-secret provider config; never carries secret material by construction.
    #[schema(value_type = Object)]
    pub config_json: serde_json::Value,
    pub has_secret: bool,
    pub provider_expires_at: Option<DateTime<Utc>>,
    pub local_expires_at: Option<DateTime<Utc>>,
    pub spend_ceiling_micros_usd: Option<i64>,
    pub spent_micros_usd: i64,
    pub last_validated_at: Option<DateTime<Utc>>,
    pub enabled: bool,
    pub connected_by_user_id: Option<Uuid>,
    pub created_by_user_id: Option<Uuid>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl From<&LlmProviderConnection> for LlmProviderResponse {
    fn from(conn: &LlmProviderConnection) -> Self {
        Self {
            id: conn.id,
            provider_ref: conn.provider_ref(),
            tenant_id: conn.tenant_id,
            kind: conn.kind.as_str().to_owned(),
            display_name: conn.display_name.clone(),
            key_label: conn.key_label.clone(),
            account_label: conn.account_label.clone(),
            config_json: conn.config_json.clone(),
            has_secret: conn.has_secret(),
            provider_expires_at: conn.provider_expires_at,
            local_expires_at: conn.local_expires_at,
            spend_ceiling_micros_usd: conn.spend_ceiling_micros_usd,
            spent_micros_usd: conn.spent_micros_usd,
            last_validated_at: conn.last_validated_at,
            enabled: conn.enabled,
            connected_by_user_id: conn.connected_by_user_id,
            created_by_user_id: conn.created_by_user_id,
            created_at: conn.created_at,
            updated_at: conn.updated_at,
        }
    }
}

/// List response for `GET /v1/llm-providers`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct LlmProviderListResponse {
    pub llm_providers: Vec<LlmProviderResponse>,
}

/// Local-policy patch fields only; secret material rotates via relogin.
#[derive(Debug, Clone, Default, PartialEq, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PatchLlmProviderRequest {
    /// At most 128 bytes, not blank.
    #[serde(default)]
    #[schema(min_length = 1, max_length = 128)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub enabled: Option<bool>,
    /// Present-with-null clears the policy expiry.
    #[serde(
        default,
        deserialize_with = "deserialize_double_option",
        skip_serializing_if = "Option::is_none"
    )]
    pub local_expires_at: Option<Option<DateTime<Utc>>>,
    /// Present-with-null clears the spend ceiling.
    #[serde(
        default,
        deserialize_with = "deserialize_double_option",
        skip_serializing_if = "Option::is_none"
    )]
    #[schema(value_type = Option<i64>, minimum = 0)]
    pub spend_ceiling_micros_usd: Option<Option<i64>>,
    /// Non-secret federation config replacement (validated per kind enrollment).
    #[serde(default)]
    #[schema(value_type = Option<Object>)]
    pub config_json: Option<serde_json::Value>,
}

impl PatchLlmProviderRequest {
    pub(crate) fn into_domain(self) -> Result<LlmProviderPatch, ApiError> {
        if let Some(name) = &self.display_name
            && (name.trim().is_empty() || name.len() > MAX_DISPLAY_NAME_BYTES)
        {
            return Err(ApiError::unprocessable(format!(
                "display_name must be 1..={MAX_DISPLAY_NAME_BYTES} bytes"
            )));
        }
        if let Some(name) = &self.display_name
            && name.contains('\0')
        {
            return Err(ApiError::unprocessable(
                "display_name must not contain NUL bytes".to_owned(),
            ));
        }
        if let Some(config) = &self.config_json
            && !config.is_object()
        {
            return Err(ApiError::unprocessable(
                "config_json must be a JSON object".to_owned(),
            ));
        }
        if let Some(config) = &self.config_json
            && json_contains_nul(config)
        {
            return Err(ApiError::unprocessable(
                "config_json must not contain NUL bytes".to_owned(),
            ));
        }
        if let Some(Some(ceiling)) = self.spend_ceiling_micros_usd
            && ceiling < 0
        {
            return Err(ApiError::unprocessable(
                "spend_ceiling_micros_usd must be >= 0".to_owned(),
            ));
        }
        Ok(LlmProviderPatch {
            display_name: self.display_name,
            enabled: self.enabled,
            config_json: self.config_json,
            local_expires_at: self.local_expires_at,
            spend_ceiling_micros_usd: self.spend_ceiling_micros_usd,
        })
    }
}

/// Disconnect acknowledgement. Deleting Factory's copy does NOT revoke a
/// standard minted provider key (revocation needs a Provisioning Key);
/// the admin must revoke `key_label` at the provider.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct DisconnectLlmProviderResponse {
    pub disconnected: bool,
    pub key_label: Option<String>,
    pub revoke_instruction: Option<String>,
}

/// One workflow LLM provider binding on the wire.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct LlmProviderBindingResponse {
    pub llm_provider_id: Uuid,
    #[schema(
        min_length = 1,
        max_length = 64,
        pattern = "^[a-z0-9][a-z0-9_-]{0,63}$"
    )]
    pub kind: String,
}

impl From<&LlmProviderBinding> for LlmProviderBindingResponse {
    fn from(b: &LlmProviderBinding) -> Self {
        Self {
            llm_provider_id: b.llm_provider_id,
            kind: b.kind.as_str().to_owned(),
        }
    }
}

/// List response for `GET` / `PUT /v1/workflows/{id}/llm-providers`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct WorkflowLlmBindingsResponse {
    pub workflow_id: Uuid,
    pub bindings: Vec<LlmProviderBindingResponse>,
}

/// Request body for `PUT /v1/workflows/{id}/llm-providers`.
#[derive(Debug, Clone, PartialEq, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ReplaceWorkflowLlmBindingsRequest {
    /// Connection ids to bind, at most 64.
    #[schema(max_items = 64)]
    pub llm_provider_ids: Vec<Uuid>,
}

impl ReplaceWorkflowLlmBindingsRequest {
    pub(crate) fn validate_len(&self) -> Result<(), ApiError> {
        if self.llm_provider_ids.len() > MAX_LLM_PROVIDER_IDS {
            return Err(ApiError::unprocessable(format!(
                "llm_provider_ids must contain at most {MAX_LLM_PROVIDER_IDS} ids"
            )));
        }
        Ok(())
    }
}

/// Federation enrollment request: non-secret provider config only.
/// Secret material is never accepted here (relogin/login flows own it).
#[derive(Debug, Clone, PartialEq, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct EnrollLlmProviderRequest {
    /// At most 128 bytes, not blank.
    #[serde(default)]
    #[schema(min_length = 1, max_length = 128)]
    pub display_name: Option<String>,
    /// Kind-specific settings. For `bedrock`: `{"role_arn", "region"}`;
    /// `external_id` is server-generated and must not be supplied.
    #[schema(value_type = Object)]
    pub config: serde_json::Value,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patch_null_clears_double_option_fields() {
        let cleared: PatchLlmProviderRequest =
            serde_json::from_str(r#"{"local_expires_at": null, "spend_ceiling_micros_usd": null}"#)
                .expect("patch with explicit nulls should deserialize");
        assert_eq!(cleared.local_expires_at, Some(None));
        assert_eq!(cleared.spend_ceiling_micros_usd, Some(None));

        let empty: PatchLlmProviderRequest =
            serde_json::from_str("{}").expect("empty patch should deserialize");
        assert_eq!(empty.local_expires_at, None);
        assert_eq!(empty.spend_ceiling_micros_usd, None);

        let set: PatchLlmProviderRequest = serde_json::from_str(
            r#"{"local_expires_at": "2030-01-01T00:00:00Z", "spend_ceiling_micros_usd": 42}"#,
        )
        .expect("patch with values should deserialize");
        assert_eq!(
            set.local_expires_at,
            Some(Some(
                "2030-01-01T00:00:00Z".parse().expect("valid timestamp")
            ))
        );
        assert_eq!(set.spend_ceiling_micros_usd, Some(Some(42)));
    }

    #[test]
    fn replace_bindings_len_validation() {
        let ok = ReplaceWorkflowLlmBindingsRequest {
            llm_provider_ids: vec![Uuid::new_v4(); MAX_LLM_PROVIDER_IDS],
        };
        assert!(ok.validate_len().is_ok());
        let too_many = ReplaceWorkflowLlmBindingsRequest {
            llm_provider_ids: vec![Uuid::new_v4(); MAX_LLM_PROVIDER_IDS + 1],
        };
        assert!(too_many.validate_len().is_err());
    }
}
