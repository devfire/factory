//! LLM provider connections and workflow bindings. Metadata only: secret
//! material never leaves the store.

use std::sync::Arc;

use factory_core::identity::AuthContext;
use factory_core::llm_provider::{
    LlmEnrollmentRegistry, LlmProviderBinding, LlmProviderConnection, LlmProviderKind,
    LlmProviderPatch, LlmProviderStore, MAX_LLM_PROVIDER_IDS, NewLlmProviderConnection,
};
use factory_core::ports::Clock;
use uuid::Uuid;

use crate::dto::{MAX_DISPLAY_NAME_BYTES, json_contains_nul};
use crate::error::ApiError;

/// A removed connection. Deleting Factory's copy does not revoke the key at
/// the provider, so the caller must show `revoke_instruction`.
pub struct Disconnected {
    pub key_label: Option<String>,
    pub revoke_instruction: Option<String>,
}

fn not_found(id: Uuid) -> ApiError {
    ApiError::not_found(format!("LLM provider connection {id} not found"))
}

fn validate_patch(patch: &LlmProviderPatch) -> Result<(), ApiError> {
    if let Some(name) = &patch.display_name {
        if name.trim().is_empty() || name.len() > MAX_DISPLAY_NAME_BYTES {
            return Err(ApiError::unprocessable(format!(
                "display_name must be 1..={MAX_DISPLAY_NAME_BYTES} bytes"
            )));
        }
        if name.contains('\0') {
            return Err(ApiError::unprocessable(
                "display_name must not contain NUL bytes",
            ));
        }
    }
    if let Some(config) = &patch.config_json {
        if !config.is_object() {
            return Err(ApiError::unprocessable("config_json must be a JSON object"));
        }
        if json_contains_nul(config) {
            return Err(ApiError::unprocessable(
                "config_json must not contain NUL bytes",
            ));
        }
    }
    if let Some(Some(ceiling)) = patch.spend_ceiling_micros_usd
        && ceiling < 0
    {
        return Err(ApiError::unprocessable(
            "spend_ceiling_micros_usd must be >= 0",
        ));
    }
    Ok(())
}

#[derive(Clone)]
pub struct LlmProviderService {
    providers: Arc<dyn LlmProviderStore>,
    enrollments: Arc<LlmEnrollmentRegistry>,
    clock: Arc<dyn Clock>,
}

impl LlmProviderService {
    #[must_use]
    pub fn new(
        providers: Arc<dyn LlmProviderStore>,
        enrollments: Arc<LlmEnrollmentRegistry>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            providers,
            enrollments,
            clock,
        }
    }

    pub async fn list(&self, auth: &AuthContext) -> Result<Vec<LlmProviderConnection>, ApiError> {
        Ok(self.providers.list_connections(auth).await?)
    }

    pub async fn get(
        &self,
        auth: &AuthContext,
        id: Uuid,
    ) -> Result<LlmProviderConnection, ApiError> {
        self.providers
            .get_connection(auth, id)
            .await?
            .ok_or_else(|| not_found(id))
    }

    /// Updates local policy fields (admin).
    pub async fn patch(
        &self,
        auth: &AuthContext,
        id: Uuid,
        mut patch: LlmProviderPatch,
    ) -> Result<LlmProviderConnection, ApiError> {
        auth.require_admin("updating LLM provider connections")?;
        validate_patch(&patch)?;
        if let Some(config) = patch.config_json.take() {
            patch.config_json = Some(self.checked_config(auth, id, config).await?);
        }
        Ok(self
            .providers
            .patch_connection(auth, id, &patch, self.clock.now())
            .await?)
    }

    /// Validates a federation config replacement against the connection
    /// kind's enrollment and returns the value to persist.
    async fn checked_config(
        &self,
        auth: &AuthContext,
        id: Uuid,
        mut config: serde_json::Value,
    ) -> Result<serde_json::Value, ApiError> {
        let existing = self.get(auth, id).await?;
        // Bedrock `external_id` is server-owned: a patch may not change or
        // clear it (that would rebind the connection to a different tenant
        // role's trust, or drop the confused-deputy guard). A patch that
        // omits it inherits the stored value, so `role_arn`/`region` can
        // still be updated.
        if existing.kind.as_str() == LlmProviderKind::BEDROCK {
            let external_id = existing
                .config_json
                .get("external_id")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| {
                    ApiError::unprocessable(
                        "existing bedrock connection is missing a server-generated `external_id`",
                    )
                })?;
            let Some(object) = config.as_object_mut() else {
                return Err(ApiError::unprocessable(
                    "bedrock config must be a JSON object",
                ));
            };
            match object.get("external_id") {
                Some(supplied) if supplied.as_str() == Some(external_id) => {}
                Some(_) => {
                    return Err(ApiError::unprocessable(
                        "bedrock `external_id` is server-generated and cannot be changed",
                    ));
                }
                None => {
                    object.insert(
                        "external_id".to_owned(),
                        serde_json::Value::String(external_id.to_owned()),
                    );
                }
            }
        }
        let kind = existing.kind.as_str();
        let Some(enrollment) = self.enrollments.get(kind) else {
            return Err(ApiError::unprocessable(format!(
                "config updates are not supported for provider kind `{kind}`"
            )));
        };
        // Interactive (PKCE login) kinds own their connection via relogin;
        // arbitrary config_json must never be persisted for them, even if an
        // enrollment's validate_config permissively accepts it.
        if enrollment.supports_interactive_login() {
            return Err(ApiError::unprocessable(format!(
                "config_json updates are not supported for interactive provider kind `{kind}`"
            )));
        }
        enrollment
            .validate_config(&config)
            .map_err(|e| ApiError::unprocessable(e.to_string()))?;
        Ok(config)
    }

    /// Deletes Factory's copy of a connection (admin). `404` if it is already
    /// gone, including when a concurrent delete wins.
    pub async fn disconnect(&self, auth: &AuthContext, id: Uuid) -> Result<Disconnected, ApiError> {
        auth.require_admin("disconnecting LLM provider connections")?;
        let existing = self.get(auth, id).await?;
        if !self
            .providers
            .delete_connection(auth, id, self.clock.now())
            .await?
        {
            return Err(not_found(id));
        }
        let revoke_instruction = existing.key_label.as_ref().map(|label| {
            format!(
                "Factory deleted its stored copy only; revoke the `{label}` key in your provider account — standard minted keys cannot revoke themselves"
            )
        });
        Ok(Disconnected {
            key_label: existing.key_label,
            revoke_instruction,
        })
    }

    pub async fn workflow_bindings(
        &self,
        auth: &AuthContext,
        workflow_id: Uuid,
    ) -> Result<Vec<LlmProviderBinding>, ApiError> {
        Ok(self
            .providers
            .list_workflow_bindings(auth, workflow_id)
            .await?)
    }

    /// Replaces a workflow's whole binding set (admin).
    pub async fn replace_workflow_bindings(
        &self,
        auth: &AuthContext,
        workflow_id: Uuid,
        provider_ids: &[Uuid],
    ) -> Result<Vec<LlmProviderBinding>, ApiError> {
        auth.require_admin("binding LLM providers to workflows")?;
        if provider_ids.len() > MAX_LLM_PROVIDER_IDS {
            return Err(ApiError::unprocessable(format!(
                "llm_provider_ids must contain at most {MAX_LLM_PROVIDER_IDS} ids"
            )));
        }
        Ok(self
            .providers
            .replace_workflow_bindings(auth, workflow_id, provider_ids, self.clock.now())
            .await?)
    }

    /// Binds a connection, superseding one of the same kind (admin).
    pub async fn bind_workflow(
        &self,
        auth: &AuthContext,
        workflow_id: Uuid,
        provider_id: Uuid,
    ) -> Result<LlmProviderBinding, ApiError> {
        auth.require_admin("binding LLM providers to workflows")?;
        Ok(self
            .providers
            .bind_workflow_llm_provider(auth, workflow_id, provider_id, self.clock.now())
            .await?)
    }

    /// Removes a binding, idempotently (admin).
    pub async fn unbind_workflow(
        &self,
        auth: &AuthContext,
        workflow_id: Uuid,
        provider_id: Uuid,
    ) -> Result<(), ApiError> {
        auth.require_admin("unbinding LLM providers from workflows")?;
        self.providers
            .unbind_workflow_llm_provider(auth, workflow_id, provider_id, self.clock.now())
            .await?;
        Ok(())
    }

    /// Enrolls a federation connection (admin only): validates the kind's
    /// non-secret config and persists a secret-less connection row.
    pub async fn enroll(
        &self,
        auth: &AuthContext,
        kind: &LlmProviderKind,
        display_name: Option<String>,
        mut config: serde_json::Value,
    ) -> Result<LlmProviderConnection, ApiError> {
        auth.require_admin("enrolling LLM provider connections")?;
        let enrollment = self.enrollments.get(kind.as_str()).ok_or_else(|| {
            ApiError::not_found(format!("unknown LLM provider kind `{}`", kind.as_str()))
        })?;
        if enrollment.supports_interactive_login() {
            return Err(ApiError::unprocessable(format!(
                "provider kind `{}` uses interactive login; use POST /v1/llm-providers/{kind}/authorize",
                kind.as_str()
            )));
        }
        let connection_id = Uuid::new_v4();
        if !config.is_object() {
            return Err(ApiError::unprocessable("config must be a JSON object"));
        }
        // Bedrock: the confused-deputy external_id is server-owned and
        // bound to (tenant_id, connection_id). A caller-supplied value
        // would let a tenant admin impersonate another connection's
        // AssumeRole, so it is rejected outright and always generated
        // here with high CSPRNG entropy.
        if kind.as_str() == LlmProviderKind::BEDROCK {
            let Some(object) = config.as_object_mut() else {
                return Err(ApiError::unprocessable(
                    "bedrock config must be a JSON object",
                ));
            };
            if object.contains_key("external_id") {
                return Err(ApiError::unprocessable(
                    "bedrock `external_id` is server-generated and must not be supplied",
                ));
            }
            object.insert(
                "external_id".to_owned(),
                serde_json::Value::String(factory_core::llm_bedrock::generate_external_id(
                    auth.tenant_id,
                    connection_id,
                )),
            );
        }
        if json_contains_nul(&config) {
            return Err(ApiError::unprocessable("config must not contain NUL bytes"));
        }
        enrollment
            .validate_config(&config)
            .map_err(|e| ApiError::unprocessable(e.to_string()))?;
        let display_name = match display_name {
            Some(name) if name.contains('\0') => {
                return Err(ApiError::unprocessable(
                    "display_name must not contain NUL bytes",
                ));
            }
            Some(name) if !name.trim().is_empty() && name.len() <= MAX_DISPLAY_NAME_BYTES => name,
            Some(_) => {
                return Err(ApiError::unprocessable(format!(
                    "display_name must be 1..={MAX_DISPLAY_NAME_BYTES} bytes"
                )));
            }
            None => format!("{} connection", kind.as_str()),
        };
        Ok(self
            .providers
            .insert_connection(
                auth,
                &NewLlmProviderConnection {
                    id: connection_id,
                    kind: kind.clone(),
                    display_name,
                    key_label: None,
                    account_label: None,
                    config_json: config,
                    secret_encrypted: None,
                    key_id: None,
                    provider_expires_at: None,
                },
                self.clock.now(),
            )
            .await?)
    }
}
