//! Run, approval, event, artifact, workflow draft, and skill-parse methods on [`FactoryClient`].

use factory_core::ids::{IdempotencyKey, Sha256Hex};
use factory_core::model::MAX_ARTIFACT_BYTES;
use reqwest::{Method, StatusCode};
use uuid::Uuid;

use super::{
    ClientError, ConvertOutcome, FactoryClient, MAX_JSON_RESPONSE_BYTES, MAX_PLAN_RESPONSE_BYTES,
    map_body_error, status_error,
};
use crate::dto::{
    ApprovalResponse, ArtifactListResponse, ConvertWorkflowApiRequest, CreateRunApiRequest,
    DecideApprovalApiRequest, EventListResponse, ParseSkillApiRequest, ParsedSkillResponse,
    PlanResponse, RunDetailResponse, RunListResponse, RunResponse, ValidateWorkflowApiRequest,
    ValidateWorkflowApiResponse, WorkflowSnapshotResponse,
};

impl FactoryClient {
    /// Submits a run via `POST /v1/runs`.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::Api`] or [`ClientError::UnexpectedStatus`] for a non-success
    /// response from `POST /v1/runs`, [`ClientError::Transport`] on request failure,
    /// [`ClientError::ResponseTooLarge`] or [`ClientError::Decode`] for an oversized or
    /// undecodable body, [`ClientError::InvalidUrl`] if the endpoint URL cannot be joined, or
    /// [`ClientError::DeadlineExceeded`] if the overall deadline expires during retries.
    pub async fn create_run(
        &self,
        idempotency_key: &IdempotencyKey,
        req: &CreateRunApiRequest,
    ) -> Result<RunResponse, ClientError> {
        self.post_json("v1/runs", Some(idempotency_key), req).await
    }

    /// Lists runs via `GET /v1/runs`.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::Api`] or [`ClientError::UnexpectedStatus`] for a non-success
    /// response from `GET /v1/runs`, [`ClientError::Transport`] on request failure,
    /// [`ClientError::ResponseTooLarge`] or [`ClientError::Decode`] for an oversized or
    /// undecodable body, [`ClientError::InvalidUrl`] if the endpoint URL cannot be joined, or
    /// [`ClientError::DeadlineExceeded`] if the overall deadline expires during retries.
    pub async fn list_runs(
        &self,
        limit: Option<u32>,
        workflow_id: Option<Uuid>,
        cursor: Option<&str>,
    ) -> Result<RunListResponse, ClientError> {
        let mut url = self.join_url("v1/runs")?;
        if let Some(l) = limit {
            url.query_pairs_mut().append_pair("limit", &l.to_string());
        }
        if let Some(id) = workflow_id {
            url.query_pairs_mut()
                .append_pair("workflow_id", &id.to_string());
        }
        if let Some(cursor) = cursor {
            url.query_pairs_mut().append_pair("cursor", cursor);
        }
        self.get_json_url(&url).await
    }

    /// Fetches run detail via `GET /v1/runs/{run_id}`.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::Api`] or [`ClientError::UnexpectedStatus`] for a non-success
    /// response (for example `404` for an unknown run) from `GET /v1/runs/{run_id}`,
    /// [`ClientError::Transport`] on request failure, [`ClientError::ResponseTooLarge`] or
    /// [`ClientError::Decode`] for an oversized or undecodable body,
    /// [`ClientError::InvalidUrl`] if the endpoint URL cannot be joined, or
    /// [`ClientError::DeadlineExceeded`] if the overall deadline expires during retries.
    pub async fn get_run_detail(&self, run_id: Uuid) -> Result<RunDetailResponse, ClientError> {
        self.get_json(&format!("v1/runs/{run_id}")).await
    }

    /// Cancels a run via `POST /v1/runs/{run_id}/cancel` under `idempotency_key`.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::Api`] or [`ClientError::UnexpectedStatus`] for a non-success
    /// response (for example `404` for an unknown run, or `409` when the run already
    /// reached another terminal state) from `POST /v1/runs/{run_id}/cancel`,
    /// [`ClientError::Transport`] on request failure, [`ClientError::ResponseTooLarge`] or
    /// [`ClientError::Decode`] for an oversized or undecodable body,
    /// [`ClientError::InvalidUrl`] if the endpoint URL cannot be joined, or
    /// [`ClientError::DeadlineExceeded`] if the overall deadline expires during retries.
    pub async fn cancel_run(
        &self,
        run_id: Uuid,
        idempotency_key: &IdempotencyKey,
    ) -> Result<RunResponse, ClientError> {
        let path = format!("v1/runs/{run_id}/cancel");
        self.request_json(
            reqwest::Method::POST,
            &path,
            Some(idempotency_key),
            None::<&()>,
        )
        .await
    }

    /// Fetches the plan via `GET /v1/runs/{run_id}/plan`.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::Api`] or [`ClientError::UnexpectedStatus`] for a non-success
    /// response (for example `404` when no plan exists) from `GET /v1/runs/{run_id}/plan`,
    /// [`ClientError::Transport`] on request failure, [`ClientError::ResponseTooLarge`] or
    /// [`ClientError::Decode`] for an oversized or undecodable body,
    /// [`ClientError::InvalidUrl`] if the endpoint URL cannot be joined, or
    /// [`ClientError::DeadlineExceeded`] if the overall deadline expires during retries.
    pub async fn get_plan(&self, run_id: Uuid) -> Result<PlanResponse, ClientError> {
        self.get_json_capped(&format!("v1/runs/{run_id}/plan"), MAX_PLAN_RESPONSE_BYTES)
            .await
    }

    /// Records an approval decision via `POST /v1/runs/{run_id}/approvals/decision`.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::Api`] or [`ClientError::UnexpectedStatus`] for a non-success
    /// response (for example `404`, `409`, or `422`) from
    /// `POST /v1/runs/{run_id}/approvals/decision`, [`ClientError::Transport`] on request
    /// failure, [`ClientError::ResponseTooLarge`] or [`ClientError::Decode`] for an oversized
    /// or undecodable body, [`ClientError::InvalidUrl`] if the endpoint URL cannot be joined,
    /// or [`ClientError::DeadlineExceeded`] if the overall deadline expires during retries.
    pub async fn decide_approval(
        &self,
        run_id: Uuid,
        idempotency_key: &IdempotencyKey,
        req: &DecideApprovalApiRequest,
    ) -> Result<ApprovalResponse, ClientError> {
        let path = format!("v1/runs/{run_id}/approvals/decision");
        self.post_json(&path, Some(idempotency_key), req).await
    }

    /// Lists run events via `GET /v1/runs/{run_id}/events`.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::Api`] or [`ClientError::UnexpectedStatus`] for a non-success
    /// response (for example `404` for an unknown run or `422` for invalid paging) from
    /// `GET /v1/runs/{run_id}/events`, [`ClientError::Transport`] on request failure,
    /// [`ClientError::ResponseTooLarge`] or [`ClientError::Decode`] for an oversized or
    /// undecodable body, [`ClientError::InvalidUrl`] if the endpoint URL cannot be joined, or
    /// [`ClientError::DeadlineExceeded`] if the overall deadline expires during retries.
    pub async fn list_events(
        &self,
        run_id: Uuid,
        after_seq: Option<i64>,
        limit: Option<u32>,
    ) -> Result<EventListResponse, ClientError> {
        let mut url = self.join_url(&format!("v1/runs/{run_id}/events"))?;
        {
            let mut pairs = url.query_pairs_mut();
            if let Some(seq) = after_seq {
                pairs.append_pair("after_seq", &seq.to_string());
            }
            if let Some(lim) = limit {
                pairs.append_pair("limit", &lim.to_string());
            }
        }
        self.get_json_url(&url).await
    }

    /// Lists artifacts via `GET /v1/runs/{run_id}/artifacts`.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::Api`] or [`ClientError::UnexpectedStatus`] for a non-success
    /// response (for example `404` for an unknown run) from `GET /v1/runs/{run_id}/artifacts`,
    /// [`ClientError::Transport`] on request failure, [`ClientError::ResponseTooLarge`] or
    /// [`ClientError::Decode`] for an oversized or undecodable body,
    /// [`ClientError::InvalidUrl`] if the endpoint URL cannot be joined, or
    /// [`ClientError::DeadlineExceeded`] if the overall deadline expires during retries.
    pub async fn list_artifacts(&self, run_id: Uuid) -> Result<ArtifactListResponse, ClientError> {
        self.get_json(&format!("v1/runs/{run_id}/artifacts")).await
    }

    /// Downloads artifact bytes via `GET /v1/runs/{run_id}/artifacts/{artifact_id}`.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::Api`] or [`ClientError::UnexpectedStatus`] for a non-success
    /// response (for example `404` for an unknown artifact) from the download endpoint,
    /// [`ClientError::Transport`] on request failure, [`ClientError::ResponseTooLarge`] if the
    /// payload exceeds the maximum artifact size, [`ClientError::InvalidUrl`] if the endpoint
    /// URL cannot be joined, or [`ClientError::DeadlineExceeded`] if the overall deadline
    /// expires during retries.
    pub async fn download_artifact(
        &self,
        run_id: Uuid,
        artifact_id: Uuid,
    ) -> Result<Vec<u8>, ClientError> {
        let url = self.join_url(&format!("v1/runs/{run_id}/artifacts/{artifact_id}"))?;
        let resp = self
            .execute_with_retry(Method::GET, &url, None, None::<&()>)
            .await?;
        factory_egress::read_body_capped(resp, MAX_ARTIFACT_BYTES)
            .await
            .map_err(|e| map_body_error(MAX_ARTIFACT_BYTES, e))
    }

    /// Validates a workflow via `POST /v1/workflows/validate`.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::Api`] or [`ClientError::UnexpectedStatus`] for a non-success
    /// response (for example `422` for an invalid workflow) from
    /// `POST /v1/workflows/validate`, [`ClientError::Transport`] on request failure,
    /// [`ClientError::ResponseTooLarge`] or [`ClientError::Decode`] for an oversized or
    /// undecodable body, [`ClientError::InvalidUrl`] if the endpoint URL cannot be joined, or
    /// [`ClientError::DeadlineExceeded`] if the overall deadline expires during retries.
    pub async fn validate_workflow(
        &self,
        workflow_yaml: String,
    ) -> Result<ValidateWorkflowApiResponse, ClientError> {
        let req = ValidateWorkflowApiRequest { workflow_yaml };
        self.post_json("v1/workflows/validate", None, &req).await
    }

    /// Converts a draft between YAML and definition JSON via
    /// `POST /v1/workflows/convert`. An invalid draft is an outcome, not an
    /// error: it carries what could still be derived from it.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::Api`] or [`ClientError::UnexpectedStatus`] for a
    /// non-success response other than `422`, and [`ClientError::Transport`],
    /// [`ClientError::ResponseTooLarge`], [`ClientError::Decode`] or
    /// [`ClientError::InvalidUrl`] as for any request.
    pub async fn convert_workflow(
        &self,
        req: &ConvertWorkflowApiRequest,
    ) -> Result<ConvertOutcome, ClientError> {
        let url = self.join_url("v1/workflows/convert")?;
        let (resp, _) = self
            .send_with_retry_status(Method::POST, &url, None, |builder| builder.json(req))
            .await?;
        let status = resp.status();
        let body = factory_egress::read_body_capped(resp, MAX_JSON_RESPONSE_BYTES)
            .await
            .map_err(|e| map_body_error(MAX_JSON_RESPONSE_BYTES, e))?;
        if status.is_success() {
            Ok(ConvertOutcome::Converted(Box::new(serde_json::from_slice(
                &body,
            )?)))
        } else if status == StatusCode::UNPROCESSABLE_ENTITY
            && let Ok(problem) = serde_json::from_slice(&body)
        {
            Ok(ConvertOutcome::Rejected(Box::new(problem)))
        } else {
            Err(status_error(status, &Method::POST, &url, &body))
        }
    }

    /// Reads an inline workflow definition via
    /// `GET /v1/workflows/snapshots/{sha256}`.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::Api`] (for example `404` when no run used the
    /// definition) and the other errors of any `GET`.
    pub async fn get_workflow_snapshot(
        &self,
        sha256: &Sha256Hex,
        limit: Option<u32>,
    ) -> Result<WorkflowSnapshotResponse, ClientError> {
        let mut url = self.join_url(&format!("v1/workflows/snapshots/{}", sha256.as_str()))?;
        if let Some(l) = limit {
            url.query_pairs_mut().append_pair("limit", &l.to_string());
        }
        self.get_json_url(&url).await
    }

    /// Parses a `SKILL.md` via `POST /v1/skills/parse`, storing nothing.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::Api`] (for example `422` for an invalid
    /// document) and the other errors of any `POST`.
    pub async fn parse_skill(&self, markdown: String) -> Result<ParsedSkillResponse, ClientError> {
        let req = ParseSkillApiRequest { markdown };
        self.post_json("v1/skills/parse", None, &req).await
    }
}
