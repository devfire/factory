//! Typed client helpers for `/v1/forge/connections` and `/v1/repositories`.

use reqwest::Method;
use uuid::Uuid;

use crate::client::{ClientError, FactoryClient};
use crate::dto::{
    AvailableRepositoriesResponse, BulkCreateRepositoriesRequest, BulkCreateRepositoriesResponse,
    CreateRepositoryRequest, ForgeAuthorizationResponse, ForgeConnectionListResponse,
    RepositoryListResponse, RepositoryResponse, ResolvedRefResponse, UpdateRepositoryRequest,
};

impl FactoryClient {
    /// Starts connecting GitHub App installations (tenant admin only).
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] on HTTP or decode failure.
    pub async fn authorize_forge_connection(
        &self,
    ) -> Result<ForgeAuthorizationResponse, ClientError> {
        self.request_json::<(), _>(Method::POST, "v1/forge/connections/authorize", None, None)
            .await
    }

    /// Lists connected installations.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] on HTTP or decode failure.
    pub async fn list_forge_connections(&self) -> Result<ForgeConnectionListResponse, ClientError> {
        self.get_json("v1/forge/connections").await
    }

    /// Disconnects an installation.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] on HTTP or transport failure.
    pub async fn delete_forge_connection(&self, id: Uuid) -> Result<(), ClientError> {
        self.delete_empty(&format!("v1/forge/connections/{id}"))
            .await
    }

    /// Registers a repository.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] on HTTP or decode failure.
    pub async fn create_repository(
        &self,
        req: &CreateRepositoryRequest,
    ) -> Result<RepositoryResponse, ClientError> {
        self.post_json("v1/repositories", None, req).await
    }

    /// Repositories a connection's installation can reach that are not
    /// registered yet (tenant admin only).
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] on HTTP or decode failure.
    pub async fn list_available_repositories(
        &self,
        connection_id: Uuid,
    ) -> Result<AvailableRepositoriesResponse, ClientError> {
        self.get_json(&format!(
            "v1/forge/connections/{connection_id}/available-repositories"
        ))
        .await
    }

    /// Registers several repositories at once (tenant admin only).
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] on HTTP or decode failure.
    pub async fn create_repositories_bulk(
        &self,
        req: &BulkCreateRepositoriesRequest,
    ) -> Result<BulkCreateRepositoriesResponse, ClientError> {
        self.post_json("v1/repositories/bulk", None, req).await
    }

    /// Lists repositories.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] on HTTP or decode failure.
    pub async fn list_repositories(
        &self,
        limit: Option<u32>,
        cursor: Option<&str>,
    ) -> Result<RepositoryListResponse, ClientError> {
        let mut url = self.join_url("v1/repositories")?;
        if let Some(limit) = limit {
            url.query_pairs_mut()
                .append_pair("limit", &limit.to_string());
        }
        if let Some(cursor) = cursor {
            url.query_pairs_mut().append_pair("cursor", cursor);
        }
        self.get_json_url(&url).await
    }

    /// Fetches one repository.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] on HTTP or decode failure.
    pub async fn get_repository(&self, id: Uuid) -> Result<RepositoryResponse, ClientError> {
        self.get_json(&format!("v1/repositories/{id}")).await
    }

    /// The commit `git_ref` points at, resolved by the server through its
    /// GitHub App.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] on HTTP (`403` not permitted to run, `422`
    /// unknown ref) or decode failure.
    pub async fn resolve_repository_ref(
        &self,
        id: Uuid,
        git_ref: &str,
    ) -> Result<ResolvedRefResponse, ClientError> {
        let mut url = self.join_url(&format!("v1/repositories/{id}/commit"))?;
        url.query_pairs_mut().append_pair("ref", git_ref);
        self.get_json_url(&url).await
    }

    /// Changes a repository's settings.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] on HTTP or decode failure.
    pub async fn update_repository(
        &self,
        id: Uuid,
        req: &UpdateRepositoryRequest,
    ) -> Result<RepositoryResponse, ClientError> {
        let path = format!("v1/repositories/{id}");
        self.request_json(Method::PATCH, &path, None, Some(req))
            .await
    }

    /// Removes a repository.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] on HTTP or transport failure.
    pub async fn delete_repository(&self, id: Uuid) -> Result<(), ClientError> {
        self.delete_empty(&format!("v1/repositories/{id}")).await
    }
}
