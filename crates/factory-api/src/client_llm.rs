//! Typed client helpers for LLM provider connections and workflow
//! bindings (`/v1/llm-providers`, `/v1/workflows/{id}/llm-providers`).
//! Response types are the handler DTOs, so wire shape cannot drift here.

use reqwest::Method;
use uuid::Uuid;

use crate::client::{ClientError, FactoryClient};
use crate::handlers::llm_providers::{
    LlmProviderBindingResponse, LlmProviderListResponse, WorkflowLlmBindingsResponse,
};

impl FactoryClient {
    /// Lists the caller's tenant LLM provider connections (metadata only).
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] on HTTP, URL, or decode failure.
    pub async fn list_llm_providers(&self) -> Result<LlmProviderListResponse, ClientError> {
        self.request_json::<(), LlmProviderListResponse>(
            Method::GET,
            "v1/llm-providers",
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
        let path = format!("v1/workflows/{workflow_id}/llm-providers");
        self.request_json::<(), WorkflowLlmBindingsResponse>(Method::GET, &path, None, None)
            .await
    }

    /// Binds one LLM provider connection to a workflow (admin only;
    /// at most one connection per provider kind per workflow).
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] on HTTP (`403` non-admin, `404` absent,
    /// `409` kind already bound) or decode failure.
    pub async fn bind_workflow_llm_provider(
        &self,
        workflow_id: Uuid,
        llm_provider_id: Uuid,
    ) -> Result<LlmProviderBindingResponse, ClientError> {
        let path = format!("v1/workflows/{workflow_id}/llm-providers/{llm_provider_id}");
        self.request_json::<(), LlmProviderBindingResponse>(
            Method::POST,
            &path,
            None,
            None,
        )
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
        let path = format!("v1/workflows/{workflow_id}/llm-providers/{llm_provider_id}");
        self.request_empty::<()>(Method::DELETE, &path, None, None)
            .await
    }
}
