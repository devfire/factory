//! Typed [`FactoryClient`] helpers for `/v1/work-items` and `/v1/intake-rules`.

use factory_core::ids::IdempotencyKey;
use reqwest::Method;
use uuid::Uuid;

use crate::client::{ClientError, FactoryClient};
use crate::dto::{
    CreateIntakeRuleRequest, CreateWorkItemRequest, IntakeRuleListResponse, IntakeRuleResponse,
    UpdateIntakeRuleRequest, UpdateWorkItemRequest, WorkItemListResponse, WorkItemResponse,
    WorkItemStatusDto, WorkPriorityDto,
};

/// Optional filter parameters for [`FactoryClient::list_work_items`].
#[derive(Debug, Clone, Default)]
pub struct ListWorkItemsParams {
    pub statuses: Vec<WorkItemStatusDto>,
    pub repository_id: Option<Uuid>,
    pub priority: Option<WorkPriorityDto>,
    pub limit: Option<u32>,
    pub cursor: Option<String>,
}

impl FactoryClient {
    /// Enqueues a work item into the prioritised backlog.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] on HTTP or decode failure.
    pub async fn create_work_item(
        &self,
        idempotency_key: &IdempotencyKey,
        req: &CreateWorkItemRequest,
    ) -> Result<WorkItemResponse, ClientError> {
        self.post_json("v1/work-items", Some(idempotency_key), req)
            .await
    }

    /// Lists work items in the active tenant's backlog.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] on HTTP or decode failure.
    pub async fn list_work_items(
        &self,
        params: &ListWorkItemsParams,
    ) -> Result<WorkItemListResponse, ClientError> {
        let mut url = self.join_url("v1/work-items")?;
        {
            let mut pairs = url.query_pairs_mut();
            if !params.statuses.is_empty() {
                let mut values = Vec::with_capacity(params.statuses.len());
                for status in &params.statuses {
                    let s = serde_json::to_value(status)?;
                    if let Some(val) = s.as_str() {
                        values.push(val.to_owned());
                    }
                }
                pairs.append_pair("status", &values.join(","));
            }
            if let Some(repo_id) = params.repository_id {
                pairs.append_pair("repository_id", &repo_id.to_string());
            }
            if let Some(priority) = params.priority {
                let p = serde_json::to_value(priority)?;
                if let Some(val) = p.as_str() {
                    pairs.append_pair("priority", val);
                }
            }
            if let Some(limit) = params.limit {
                pairs.append_pair("limit", &limit.to_string());
            }
            if let Some(cursor) = &params.cursor {
                pairs.append_pair("cursor", cursor);
            }
        }
        self.get_json_url(&url).await
    }

    /// Fetches a single work item.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] on HTTP or decode failure.
    pub async fn get_work_item(&self, id: Uuid) -> Result<WorkItemResponse, ClientError> {
        self.get_json(&format!("v1/work-items/{id}")).await
    }

    /// Updates editable fields on a work item (such as priority).
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] on HTTP or decode failure.
    pub async fn update_work_item(
        &self,
        id: Uuid,
        req: &UpdateWorkItemRequest,
    ) -> Result<WorkItemResponse, ClientError> {
        let path = format!("v1/work-items/{id}");
        self.request_json(Method::PATCH, &path, None, Some(req))
            .await
    }

    /// Cancels a queued or pending-triage work item.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] on HTTP or decode failure.
    pub async fn cancel_work_item(&self, id: Uuid) -> Result<WorkItemResponse, ClientError> {
        let path = format!("v1/work-items/{id}/cancel");
        self.request_json(Method::POST, &path, None, None::<&()>)
            .await
    }

    /// Retries a failed, timed-out, or cancelled work item.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] on HTTP or decode failure.
    pub async fn retry_work_item(&self, id: Uuid) -> Result<WorkItemResponse, ClientError> {
        let path = format!("v1/work-items/{id}/retry");
        self.request_json(Method::POST, &path, None, None::<&()>)
            .await
    }

    /// Creates an intake rule (tenant admin only).
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] on HTTP or decode failure.
    pub async fn create_intake_rule(
        &self,
        req: &CreateIntakeRuleRequest,
    ) -> Result<IntakeRuleResponse, ClientError> {
        self.post_json("v1/intake-rules", None, req).await
    }

    /// Lists active intake rules.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] on HTTP or decode failure.
    pub async fn list_intake_rules(
        &self,
        repository_id: Option<Uuid>,
        limit: Option<u32>,
        cursor: Option<&str>,
    ) -> Result<IntakeRuleListResponse, ClientError> {
        let mut url = self.join_url("v1/intake-rules")?;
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

    /// Fetches a single intake rule.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] on HTTP or decode failure.
    pub async fn get_intake_rule(&self, id: Uuid) -> Result<IntakeRuleResponse, ClientError> {
        self.get_json(&format!("v1/intake-rules/{id}")).await
    }

    /// Updates an intake rule (tenant admin only).
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] on HTTP or decode failure.
    pub async fn update_intake_rule(
        &self,
        id: Uuid,
        req: &UpdateIntakeRuleRequest,
    ) -> Result<IntakeRuleResponse, ClientError> {
        let path = format!("v1/intake-rules/{id}");
        self.request_json(Method::PATCH, &path, None, Some(req))
            .await
    }

    /// Archives an intake rule (tenant admin only).
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] on HTTP or transport failure.
    pub async fn delete_intake_rule(&self, id: Uuid) -> Result<(), ClientError> {
        self.delete_empty(&format!("v1/intake-rules/{id}")).await
    }

    /// Sends a signed GitHub webhook payload to `POST /webhooks/github`.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] on HTTP or decode failure.
    pub async fn deliver_github_webhook(
        &self,
        delivery_id: &str,
        event: &str,
        signature_256: &str,
        raw_body: Vec<u8>,
    ) -> Result<crate::dto::WebhookAckResponse, ClientError> {
        self.post_raw_json(
            "webhooks/github",
            &[
                ("x-github-delivery", delivery_id),
                ("x-github-event", event),
                ("x-hub-signature-256", signature_256),
            ],
            raw_body,
        )
        .await
    }
}
