//! Typed client helpers for LLM provider connections and workflow
//! bindings (`/v1/llm-providers`, `/v1/workflows/{id}/llm-providers`).
//! Response types are the handler DTOs, so wire shape cannot drift here.

use factory_core::llm_provider::LlmProviderKind;
use reqwest::Method;
use uuid::Uuid;

use crate::client::{ClientError, FactoryClient};
use crate::dto::{
    DisconnectLlmProviderResponse, EnrollLlmProviderRequest, LlmProviderBindingResponse,
    LlmProviderListResponse, LlmProviderResponse, OAuthAuthorizationResponse,
    PatchLlmProviderRequest, ReplaceWorkflowLlmBindingsRequest, WorkflowLlmBindingsResponse,
};

/// Validated so the value cannot steer the request to another path.
fn parse_kind(kind: &str) -> Result<LlmProviderKind, ClientError> {
    LlmProviderKind::parse(kind)
        .map_err(|_| ClientError::InvalidUrl(format!("invalid provider kind `{kind}`")))
}

impl FactoryClient {
    /// Lists the caller's tenant LLM provider connections (metadata only),
    /// optionally only those whose display name, provider ref or kind is
    /// exactly `name`.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] on HTTP, URL, or decode failure.
    pub async fn list_llm_providers(
        &self,
        name: Option<&str>,
    ) -> Result<LlmProviderListResponse, ClientError> {
        let mut url = self.join_url("v1/llm-providers")?;
        if let Some(name) = name {
            url.query_pairs_mut().append_pair("name", name);
        }
        self.get_json_url(&url).await
    }

    /// Fetches one connection's metadata.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] on HTTP (`404` when missing) or decode failure.
    pub async fn get_llm_provider(&self, id: Uuid) -> Result<LlmProviderResponse, ClientError> {
        self.get_json(&format!("v1/llm-providers/{id}")).await
    }

    /// Changes a connection's local policy (admin only).
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] on HTTP or decode failure.
    pub async fn patch_llm_provider(
        &self,
        id: Uuid,
        req: &PatchLlmProviderRequest,
    ) -> Result<LlmProviderResponse, ClientError> {
        let path = format!("v1/llm-providers/{id}");
        self.request_json(Method::PATCH, &path, None, Some(req))
            .await
    }

    /// Disconnects a connection (admin only).
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] on HTTP or decode failure.
    pub async fn delete_llm_provider(
        &self,
        id: Uuid,
    ) -> Result<DisconnectLlmProviderResponse, ClientError> {
        let path = format!("v1/llm-providers/{id}");
        self.request_json::<(), _>(Method::DELETE, &path, None, None)
            .await
    }

    /// Enrolls a connection of a federated `kind` from non-secret config
    /// (admin only).
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] on HTTP or decode failure.
    pub async fn enroll_llm_provider(
        &self,
        kind: &str,
        req: &EnrollLlmProviderRequest,
    ) -> Result<LlmProviderResponse, ClientError> {
        let path = format!("v1/llm-providers/{}/enroll", parse_kind(kind)?.as_str());
        self.post_json(&path, None, req).await
    }

    /// Replaces a workflow's LLM bindings; an empty list clears them (admin
    /// only).
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] on HTTP or decode failure.
    pub async fn replace_workflow_llm_bindings(
        &self,
        workflow_id: Uuid,
        req: &ReplaceWorkflowLlmBindingsRequest,
    ) -> Result<WorkflowLlmBindingsResponse, ClientError> {
        let path = format!("v1/workflows/{workflow_id}/llm-providers");
        self.request_json(Method::PUT, &path, None, Some(req)).await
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
        let kind = parse_kind(kind)?;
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
