//! Typed [`FactoryClient`] helpers for `/v1/schedules`.

use reqwest::Method;
use uuid::Uuid;

use crate::client::{ClientError, FactoryClient};
use crate::dto::{
    CreateScheduleRequest, ScheduleListResponse, ScheduleResponse, UpdateScheduleRequest,
};

impl FactoryClient {
    /// Creates a recurring schedule (tenant admin only).
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] on HTTP or decode failure.
    pub async fn create_schedule(
        &self,
        req: &CreateScheduleRequest,
    ) -> Result<ScheduleResponse, ClientError> {
        self.post_json("v1/schedules", None, req).await
    }

    /// Lists active schedules.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] on HTTP or decode failure.
    pub async fn list_schedules(
        &self,
        repository_id: Option<Uuid>,
        limit: Option<u32>,
        cursor: Option<&str>,
    ) -> Result<ScheduleListResponse, ClientError> {
        let mut url = self.join_url("v1/schedules")?;
        {
            let mut pairs = url.query_pairs_mut();
            if let Some(repo_id) = repository_id {
                pairs.append_pair("repository_id", &repo_id.to_string());
            }
            if let Some(limit) = limit {
                pairs.append_pair("limit", &limit.to_string());
            }
            if let Some(cursor) = cursor {
                pairs.append_pair("cursor", cursor);
            }
        }
        self.get_json_url(&url).await
    }

    /// Fetches a single schedule.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] on HTTP or decode failure.
    pub async fn get_schedule(&self, id: Uuid) -> Result<ScheduleResponse, ClientError> {
        self.get_json(&format!("v1/schedules/{id}")).await
    }

    /// Updates a schedule (tenant admin only).
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] on HTTP or decode failure.
    pub async fn update_schedule(
        &self,
        id: Uuid,
        req: &UpdateScheduleRequest,
    ) -> Result<ScheduleResponse, ClientError> {
        let path = format!("v1/schedules/{id}");
        self.request_json(Method::PATCH, &path, None, Some(req))
            .await
    }

    /// Archives a schedule (tenant admin only).
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] on HTTP or transport failure.
    pub async fn delete_schedule(&self, id: Uuid) -> Result<(), ClientError> {
        self.delete_empty(&format!("v1/schedules/{id}")).await
    }
}
