//! Live snapshot streams of the tenant's listed resources. Each item is the
//! body of the matching list call.

use uuid::Uuid;

use crate::client::{ClientError, FactoryClient};
use crate::client_stream::SnapshotStream;
use crate::dto::{
    ForgeConnectionListResponse, LlmProviderListResponse, McpServerListResponse,
    RepositoryListResponse, ScheduleListResponse, SkillListResponse, WorkflowListResponse,
    WorkflowPageResponse,
};

impl FactoryClient {
    /// Follows the saved workflows via `GET /v1/workflows/events/stream`.
    ///
    /// # Errors
    ///
    /// As [`FactoryClient::stream_run_events`].
    pub async fn stream_workflows(
        &self,
        name: Option<&str>,
        limit: Option<u32>,
    ) -> Result<SnapshotStream<'_, WorkflowListResponse>, ClientError> {
        let mut url = self.join_url("v1/workflows/events/stream")?;
        if let Some(name) = name {
            url.query_pairs_mut().append_pair("name", name);
        }
        if let Some(limit) = limit {
            url.query_pairs_mut()
                .append_pair("limit", &limit.to_string());
        }
        self.open_snapshots(url).await
    }

    /// Follows one saved workflow with its bindings via
    /// `GET /v1/workflows/{workflow_id}/events/stream`.
    ///
    /// # Errors
    ///
    /// As [`FactoryClient::stream_run_events`].
    pub async fn stream_workflow(
        &self,
        workflow_id: Uuid,
    ) -> Result<SnapshotStream<'_, WorkflowPageResponse>, ClientError> {
        let url = self.join_url(&format!("v1/workflows/{workflow_id}/events/stream"))?;
        self.open_snapshots(url).await
    }

    /// Follows the schedules via `GET /v1/schedules/events/stream`.
    ///
    /// # Errors
    ///
    /// As [`FactoryClient::stream_run_events`].
    pub async fn stream_schedules(
        &self,
        repository_id: Option<Uuid>,
        limit: Option<u32>,
    ) -> Result<SnapshotStream<'_, ScheduleListResponse>, ClientError> {
        let mut url = self.join_url("v1/schedules/events/stream")?;
        if let Some(id) = repository_id {
            url.query_pairs_mut()
                .append_pair("repository_id", &id.to_string());
        }
        if let Some(limit) = limit {
            url.query_pairs_mut()
                .append_pair("limit", &limit.to_string());
        }
        self.open_snapshots(url).await
    }

    /// Follows the registered repositories via
    /// `GET /v1/repositories/events/stream`.
    ///
    /// # Errors
    ///
    /// As [`FactoryClient::stream_run_events`].
    pub async fn stream_repositories(
        &self,
        limit: Option<u32>,
    ) -> Result<SnapshotStream<'_, RepositoryListResponse>, ClientError> {
        let mut url = self.join_url("v1/repositories/events/stream")?;
        if let Some(limit) = limit {
            url.query_pairs_mut()
                .append_pair("limit", &limit.to_string());
        }
        self.open_snapshots(url).await
    }

    /// Follows the forge installations via
    /// `GET /v1/forge/connections/events/stream`.
    ///
    /// # Errors
    ///
    /// As [`FactoryClient::stream_run_events`].
    pub async fn stream_forge_connections(
        &self,
    ) -> Result<SnapshotStream<'_, ForgeConnectionListResponse>, ClientError> {
        let url = self.join_url("v1/forge/connections/events/stream")?;
        self.open_snapshots(url).await
    }

    /// Follows the LLM connections via `GET /v1/llm-providers/events/stream`.
    ///
    /// # Errors
    ///
    /// As [`FactoryClient::stream_run_events`].
    pub async fn stream_llm_providers(
        &self,
    ) -> Result<SnapshotStream<'_, LlmProviderListResponse>, ClientError> {
        let url = self.join_url("v1/llm-providers/events/stream")?;
        self.open_snapshots(url).await
    }

    /// Follows the MCP servers via `GET /v1/mcp-servers/events/stream`.
    ///
    /// # Errors
    ///
    /// As [`FactoryClient::stream_run_events`].
    pub async fn stream_mcp_servers(
        &self,
    ) -> Result<SnapshotStream<'_, McpServerListResponse>, ClientError> {
        let url = self.join_url("v1/mcp-servers/events/stream")?;
        self.open_snapshots(url).await
    }

    /// Follows the skills via `GET /v1/skills/events/stream`.
    ///
    /// # Errors
    ///
    /// As [`FactoryClient::stream_run_events`].
    pub async fn stream_skills(
        &self,
    ) -> Result<SnapshotStream<'_, SkillListResponse>, ClientError> {
        let url = self.join_url("v1/skills/events/stream")?;
        self.open_snapshots(url).await
    }
}
