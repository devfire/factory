use factory_core::ids::IdempotencyKey;
use reqwest::Method;
use uuid::Uuid;

use crate::client::{ClientError, FactoryClient};
use crate::dto::{
    CreateWorkflowApiRequest, CreateWorkflowRevisionApiRequest, UpdateWorkflowMetadataApiRequest,
    WorkflowDetailResponse, WorkflowListResponse, WorkflowResponse, WorkflowRevisionListResponse,
    WorkflowRevisionResponse,
};

impl FactoryClient {
    /// Creates a new workflow via `POST /v1/workflows`.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] on HTTP, validation, conflict, or decode failure.
    pub async fn create_workflow(
        &self,
        idempotency_key: &IdempotencyKey,
        req: &CreateWorkflowApiRequest,
    ) -> Result<WorkflowDetailResponse, ClientError> {
        self.post_json("v1/workflows", Some(idempotency_key), req)
            .await
    }

    /// Lists active workflows via `GET /v1/workflows`.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] on HTTP, URL, or decode failure.
    pub async fn list_workflows(
        &self,
        name: Option<&str>,
        limit: Option<u32>,
        cursor: Option<&str>,
    ) -> Result<WorkflowListResponse, ClientError> {
        let mut url = self.join_url("v1/workflows")?;
        {
            let mut pairs = url.query_pairs_mut();
            if let Some(n) = name {
                pairs.append_pair("name", n);
            }
            if let Some(l) = limit {
                pairs.append_pair("limit", &l.to_string());
            }
            if let Some(c) = cursor {
                pairs.append_pair("cursor", c);
            }
        }
        self.get_json_url(&url).await
    }

    /// Fetches a workflow and its latest revision via `GET /v1/workflows/{workflow_id}`.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] on HTTP (`404` when missing) or decode failure.
    pub async fn get_workflow(
        &self,
        workflow_id: Uuid,
    ) -> Result<WorkflowDetailResponse, ClientError> {
        self.get_json(&format!("v1/workflows/{workflow_id}")).await
    }

    /// Updates mutable workflow metadata via `PATCH /v1/workflows/{workflow_id}`.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] on HTTP or decode failure.
    pub async fn update_workflow(
        &self,
        workflow_id: Uuid,
        req: &UpdateWorkflowMetadataApiRequest,
    ) -> Result<WorkflowResponse, ClientError> {
        let path = format!("v1/workflows/{workflow_id}");
        self.request_json(Method::PATCH, &path, None, Some(req))
            .await
    }

    /// Archives (soft-deletes) a workflow via `DELETE /v1/workflows/{workflow_id}`.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] on HTTP (`404` when missing) or transport failure.
    pub async fn delete_workflow(&self, workflow_id: Uuid) -> Result<(), ClientError> {
        self.delete_empty(&format!("v1/workflows/{workflow_id}"))
            .await
    }

    /// Lists revisions for a workflow via `GET /v1/workflows/{workflow_id}/revisions`.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] on HTTP or decode failure.
    pub async fn list_workflow_revisions(
        &self,
        workflow_id: Uuid,
        limit: Option<u32>,
        cursor: Option<&str>,
    ) -> Result<WorkflowRevisionListResponse, ClientError> {
        let mut url = self.join_url(&format!("v1/workflows/{workflow_id}/revisions"))?;
        {
            let mut pairs = url.query_pairs_mut();
            if let Some(l) = limit {
                pairs.append_pair("limit", &l.to_string());
            }
            if let Some(c) = cursor {
                pairs.append_pair("cursor", c);
            }
        }
        self.get_json_url(&url).await
    }

    /// Publishes a new revision via `POST /v1/workflows/{workflow_id}/revisions`.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] on HTTP, conflict, validation, or decode failure.
    pub async fn create_workflow_revision(
        &self,
        workflow_id: Uuid,
        idempotency_key: &IdempotencyKey,
        req: &CreateWorkflowRevisionApiRequest,
    ) -> Result<WorkflowRevisionResponse, ClientError> {
        let path = format!("v1/workflows/{workflow_id}/revisions");
        self.post_json(&path, Some(idempotency_key), req).await
    }

    /// Fetches a specific revision via `GET /v1/workflows/{workflow_id}/revisions/{revision}`.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] on HTTP or decode failure.
    pub async fn get_workflow_revision(
        &self,
        workflow_id: Uuid,
        revision: u32,
    ) -> Result<WorkflowRevisionResponse, ClientError> {
        self.get_json(&format!("v1/workflows/{workflow_id}/revisions/{revision}"))
            .await
    }
}
