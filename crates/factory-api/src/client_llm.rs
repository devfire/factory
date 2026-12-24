//! Typed client helpers for LLM provider connections and workflow
//! bindings (`/v1/llm-providers`, `/v1/workflows/{id}/llm-providers`).
//! Response types are the handler DTOs, so wire shape cannot drift here.

use factory_core::llm_provider::LlmProviderKind;
use reqwest::Method;
use uuid::Uuid;

use crate::client::{ClientError, FactoryClient};
use crate::dto::{
    LlmProviderBindingResponse, LlmProviderListResponse, OAuthAuthorizationResponse,
    WorkflowLlmBindingsResponse,
};

impl FactoryClient {
    /// Lists the caller's tenant LLM provider connections (metadata only).
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] on HTTP, URL, or decode failure.
    pub async fn list_llm_providers(&self) -> Result<LlmProviderListResponse, ClientError> {
        self.get_json("v1/llm-providers").await
    }

    /// Starts an interactive login for a new connection of `kind` (admin
    /// only).
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] on HTTP or decode failure.
    pub async fn authorize_llm_provider(
        &self,
        kind: &str,
    ) -> Result<OAuthAuthorizationResponse, ClientError> {
        // Validated so the value cannot steer the request to another path.
        let kind = LlmProviderKind::parse(kind)
            .map_err(|_| ClientError::InvalidUrl(format!("invalid provider kind `{kind}`")))?;
        self.request_json::<(), _>(
            Method::POST,
            &format!("v1/llm-providers/{}/authorize", kind.as_str()),
            None,
            None,
        )
        .await
    }

    /// Starts an interactive login that renews connection `id` (admin only).
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] on HTTP or decode failure.
    pub async fn relogin_llm_provider(
        &self,
        id: Uuid,
    ) -> Result<OAuthAuthorizationResponse, ClientError> {
        self.request_json::<(), _>(
            Method::POST,
            &format!("v1/llm-providers/{id}/relogin"),
            None,
            None,
        )
        .await
    }

    /// Lists a workflow's LLM bindings in the caller's tenant.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] on HTTP (`404` when missing) or decode failure.
    pub async fn list_workflow_llm_bindings(
        &self,
        workflow_id: Uuid,
    ) -> Result<WorkflowLlmBindingsResponse, ClientError> {
        self.get_json(&format!("v1/workflows/{workflow_id}/llm-providers"))
            .await
    }

    /// Binds one LLM provider connection to a workflow (admin only;
    /// supersedes any existing binding of the same provider kind).
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] on HTTP (`403` non-admin, `404` absent)
    /// or decode failure.
    pub async fn bind_workflow_llm_provider(
        &self,
        workflow_id: Uuid,
        llm_provider_id: Uuid,
    ) -> Result<LlmProviderBindingResponse, ClientError> {
        let path = format!("v1/workflows/{workflow_id}/llm-providers/{llm_provider_id}");
        self.request_json::<(), _>(Method::POST, &path, None, None)
            .await
    }

    /// Unbinds one LLM provider connection from a workflow (admin only,
    /// idempotent server-side).
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] on HTTP (`403` non-admin, `404` workflow absent).
    pub async fn unbind_workflow_llm_provider(
        &self,
        workflow_id: Uuid,
        llm_provider_id: Uuid,
    ) -> Result<(), ClientError> {
        self.delete_empty(&format!(
            "v1/workflows/{workflow_id}/llm-providers/{llm_provider_id}"
        ))
        .await
    }
}
