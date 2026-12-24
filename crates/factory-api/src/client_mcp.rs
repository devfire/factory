//! Typed client helpers for MCP servers and workflow MCP bindings.

use reqwest::Method;
use uuid::Uuid;

use crate::client::{ClientError, FactoryClient};
use crate::dto::{
    BindMcpServerRequest, ClearMcpOAuthResponse, CreateMcpServerRequest, DeleteMcpServerResponse,
    McpBindingResponse, McpServerListResponse, McpServerResponse, OAuthAuthorizationResponse,
    PatchMcpServerRequest, ReplaceWorkflowMcpBindingsRequest, WorkflowMcpBindingsResponse,
};

impl FactoryClient {
    /// Lists MCP servers, or only the one named exactly `name`.
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP or decode failure.
    pub async fn list_mcp_servers(
        &self,
        name: Option<&str>,
    ) -> Result<McpServerListResponse, ClientError> {
        let mut url = self.join_url("v1/mcp-servers")?;
        if let Some(name) = name {
            url.query_pairs_mut().append_pair("name", name);
        }
        self.get_json_url(&url).await
    }
    /// # Errors
    /// Returns [`ClientError`] on HTTP or decode failure.
    pub async fn get_mcp_server(&self, id: Uuid) -> Result<McpServerResponse, ClientError> {
        self.get_json(&format!("v1/mcp-servers/{id}")).await
    }
    /// # Errors
    /// Returns [`ClientError`] on HTTP or decode failure.
    pub async fn create_mcp_server(
        &self,
        req: &CreateMcpServerRequest,
    ) -> Result<McpServerResponse, ClientError> {
        self.request_json(Method::POST, "v1/mcp-servers", None, Some(req))
            .await
    }
    /// # Errors
    /// Returns [`ClientError`] on HTTP or decode failure.
    pub async fn patch_mcp_server(
        &self,
        id: Uuid,
        req: &PatchMcpServerRequest,
    ) -> Result<McpServerResponse, ClientError> {
        self.request_json(
            Method::PATCH,
            &format!("v1/mcp-servers/{id}"),
            None,
            Some(req),
        )
        .await
    }
    /// # Errors
    /// Returns [`ClientError`] on HTTP or decode failure.
    pub async fn delete_mcp_server(
        &self,
        id: Uuid,
    ) -> Result<DeleteMcpServerResponse, ClientError> {
        self.request_json::<(), _>(Method::DELETE, &format!("v1/mcp-servers/{id}"), None, None)
            .await
    }
    /// Starts OAuth for a server (admin only).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP or decode failure.
    pub async fn authorize_mcp_server(
        &self,
        id: Uuid,
    ) -> Result<OAuthAuthorizationResponse, ClientError> {
        self.request_json::<(), _>(
            Method::POST,
            &format!("v1/mcp-servers/{id}/oauth/authorize"),
            None,
            None,
        )
        .await
    }
    /// # Errors
    /// Returns [`ClientError`] on HTTP or decode failure.
    pub async fn clear_mcp_oauth(&self, id: Uuid) -> Result<ClearMcpOAuthResponse, ClientError> {
        self.request_json::<(), _>(
            Method::POST,
            &format!("v1/mcp-servers/{id}/clear-oauth"),
            None,
            None,
        )
        .await
    }
    /// # Errors
    /// Returns [`ClientError`] on HTTP or decode failure.
    pub async fn list_workflow_mcp_bindings(
        &self,
        workflow_id: Uuid,
    ) -> Result<WorkflowMcpBindingsResponse, ClientError> {
        self.get_json(&format!("v1/workflows/{workflow_id}/mcp-servers"))
            .await
    }
    /// # Errors
    /// Returns [`ClientError`] on HTTP or decode failure.
    pub async fn replace_workflow_mcp_bindings(
        &self,
        workflow_id: Uuid,
        req: &ReplaceWorkflowMcpBindingsRequest,
    ) -> Result<WorkflowMcpBindingsResponse, ClientError> {
        self.request_json(
            Method::PUT,
            &format!("v1/workflows/{workflow_id}/mcp-servers"),
            None,
            Some(req),
        )
        .await
    }
    /// # Errors
    /// Returns [`ClientError`] on HTTP or decode failure.
    pub async fn bind_workflow_mcp_server(
        &self,
        workflow_id: Uuid,
        mcp_server_id: Uuid,
        allowed_tools: Option<Vec<String>>,
    ) -> Result<McpBindingResponse, ClientError> {
        let body = BindMcpServerRequest { allowed_tools };
        self.request_json(
            Method::POST,
            &format!("v1/workflows/{workflow_id}/mcp-servers/{mcp_server_id}"),
            None,
            Some(&body),
        )
        .await
    }
    /// # Errors
    /// Returns [`ClientError`] on HTTP or decode failure.
    pub async fn unbind_workflow_mcp_server(
        &self,
        workflow_id: Uuid,
        mcp_server_id: Uuid,
    ) -> Result<(), ClientError> {
        self.delete_empty(&format!(
            "v1/workflows/{workflow_id}/mcp-servers/{mcp_server_id}"
        ))
        .await
    }
}
