use std::fmt;
use std::time::Duration;

use factory_core::ids::IdempotencyKey;
use factory_core::model::MAX_ARTIFACT_BYTES;
use reqwest::header::{AUTHORIZATION, RETRY_AFTER};
use reqwest::{Method, Response, StatusCode};
use secrecy::{ExposeSecret, SecretString};
use serde::Serialize;
use serde::de::DeserializeOwned;
use thiserror::Error;
use tokio::time::Instant;
use url::Url;
use uuid::Uuid;

use crate::dto::{
    ApprovalResponse, ArtifactListResponse, ConvertWorkflowApiRequest, ConvertWorkflowApiResponse,
    CreateRunApiRequest, DecideApprovalApiRequest, EventListResponse, ParseSkillApiRequest,
    ParsedSkillResponse, PlanResponse, RunDetailResponse, RunListResponse, RunResponse,
    ValidateWorkflowApiRequest, ValidateWorkflowApiResponse, WorkflowDraftProblem,
    WorkflowSnapshotResponse,
};
use crate::error::ProblemDetails;
use crate::middleware::IDEMPOTENCY_KEY_HEADER;
use factory_core::ids::Sha256Hex;

pub(crate) const MAX_JSON_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
/// Upper bound on list responses (and SSE snapshot events): a full page of
/// max-size work items — `MAX_WORK_ITEMS_LIMIT` items, each with a body and
/// a rendered prompt of up to 64 KiB — with room for JSON escaping, plus
/// envelope slack. Runs and schedules carry only one 64 KiB prompt per item
/// and stay well under this; skills use their own bound of the same order.
pub(crate) const MAX_LIST_RESPONSE_BYTES: usize = 200 * 2 * 64 * 1024 * 2 + 1024 * 1024;
/// Upper bound on `GET /v1/runs/{run_id}/plan` JSON responses: a legitimate
/// `MAX_ARTIFACT_BYTES` plan plus JSON string escaping, the bound workflow
/// YAML (at most 64 KiB, escaped), and `PlanResponse` envelope metadata.
pub(crate) const MAX_PLAN_RESPONSE_BYTES: usize = MAX_ARTIFACT_BYTES * 2 + 256 * 1024;
const IDEMPOTENCY_IN_PROGRESS_URN: &str = "urn:factory:error:idempotency-in-progress";

/// Client-grade retry & timeout configuration (separate from worker `RetryPolicy`).
#[derive(Debug, Clone)]
pub struct ClientRetryPolicy {
    pub max_attempts: u32,
    pub initial_interval: Duration,
    pub max_interval: Duration,
    pub connect_timeout: Duration,
    pub per_attempt_timeout: Duration,
    pub overall_deadline: Duration,
}

impl Default for ClientRetryPolicy {
    fn default() -> Self {
        Self {
            max_attempts: 3,
            initial_interval: Duration::from_millis(200),
            max_interval: Duration::from_secs(2),
            connect_timeout: Duration::from_secs(5),
            // Above the server's 30 s request timeout: a response the server
            // is allowed to take 30 s for must not be aborted by the client.
            per_attempt_timeout: Duration::from_secs(35),
            overall_deadline: Duration::from_secs(120),
        }
    }
}

impl ClientRetryPolicy {
    fn backoff_delay(&self, attempt_number: u32) -> Duration {
        let exp = i32::try_from(attempt_number.saturating_sub(1)).unwrap_or(i32::MAX);
        let mult = 2.0_f64.powi(exp);
        let base_secs = (self.initial_interval.as_secs_f64() * mult)
            .min(self.max_interval.as_secs_f64())
            .max(0.0);
        let raw = u32::try_from(Uuid::new_v4().as_u128() & 0xFFFF_FFFF).unwrap_or(0);
        let unit = f64::from(raw) / f64::from(u32::MAX);
        let jittered = base_secs * unit.clamp(0.0, 1.0);
        Duration::from_secs_f64(if jittered.is_finite() { jittered } else { 0.0 })
    }
}

/// Errors returned by [`FactoryClient`].
#[derive(Debug, Error)]
pub enum ClientError {
    #[error("invalid API base URL: {0}")]
    InvalidUrl(String),
    #[error("HTTP client configuration error: {0}")]
    Config(String),
    #[error("API returned HTTP {status} for {method} {url}: {problem}")]
    Api {
        status: StatusCode,
        method: String,
        url: String,
        problem: Box<ProblemDetails>,
    },
    #[error(
        "API returned HTTP {status} for {method} {url}: response was not a Factory problem-details body (body: {body}); \
         the responding service may not be a Factory control plane — check that --api-url / FACTORY_API_URL \
         points at a running `factory dev` or `factory serve` and that any URL path prefix is correct"
    )]
    UnexpectedStatus {
        status: StatusCode,
        method: String,
        url: String,
        body: String,
    },
    /// An RFC 8628 error from `/auth/device/*`.
    #[error("API returned HTTP {status} for {method} {url}: {}", .error.as_str())]
    DeviceFlow {
        status: StatusCode,
        method: String,
        url: String,
        error: crate::dto::DeviceErrorCode,
    },
    #[error("HTTP transport error: {0}")]
    Transport(#[from] reqwest::Error),
    #[error("response exceeded maximum allowed size of {max_bytes} bytes")]
    ResponseTooLarge { max_bytes: usize },
    #[error("failed to decode JSON response: {0}")]
    Decode(#[from] serde_json::Error),
    #[error("overall request deadline exceeded")]
    DeadlineExceeded,
    /// A `DELETE` that failed retryably on an earlier attempt answered `404`
    /// on the retry. `execute_with_retry` returns that `404` as `Ok` because
    /// it may be reporting the earlier attempt's own success (the resource
    /// is gone), so a JSON-returning `DELETE` cannot decode it as its success
    /// body. The delete may have succeeded; the outcome is unknown. Void
    /// `DELETE`s (`request_empty`) never reach this variant: they
    /// treat the retried `404` as success.
    #[error(
        "{method} {url}: the first attempt failed retryably and this attempt answered 404; \
         the first attempt may have succeeded, so the delete outcome is unknown"
    )]
    RetryDeleteOutcomeUnknown { method: String, url: String },
    #[error("event stream closed before the run finished")]
    StreamClosed,
}

pub use crate::client_auth::{DeviceCodeResponse, DeviceTokenOutcome};
pub use crate::client_stream::{RunEventStream, RunStreamMessage, SnapshotStream};

/// Result of `POST /v1/workflows/convert`.
#[derive(Debug)]
pub enum ConvertOutcome {
    Converted(Box<ConvertWorkflowApiResponse>),
    Rejected(Box<WorkflowDraftProblem>),
}

/// Typed HTTP client for the Dark Software Factory control plane, reusing [`crate::dto`] wire types.
pub struct FactoryClient {
    pub(crate) http: reqwest::Client,
    pub(crate) base_url: Url,
    pub(crate) api_key: Option<SecretString>,
    pub(crate) policy: ClientRetryPolicy,
}

impl fmt::Debug for FactoryClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FactoryClient")
            .field("http", &self.http)
            .field("base_url", &self.base_url.as_str())
            .field(
                "api_key",
                &self.api_key.as_ref().map_or("[none]", |_| "[REDACTED]"),
            )
            .field("policy", &self.policy)
            .finish()
    }
}

impl FactoryClient {
    /// Creates a client with the default retry policy.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::InvalidUrl`] if `base_url` cannot be parsed or its scheme is not
    /// `http`/`https`, or [`ClientError::Config`] if the underlying `reqwest` client cannot be built.
    pub fn new(base_url: &str, api_key: SecretString) -> Result<Self, ClientError> {
        Self::with_policy(base_url, api_key, ClientRetryPolicy::default())
    }

    /// Creates a client with the given retry policy.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::InvalidUrl`] if `base_url` cannot be parsed or its scheme is not
    /// `http`/`https`, or [`ClientError::Config`] if the `reqwest` client cannot be built with
    /// the policy's connect timeout.
    pub fn with_policy(
        base_url: &str,
        api_key: SecretString,
        policy: ClientRetryPolicy,
    ) -> Result<Self, ClientError> {
        Self::with_token(base_url, Some(api_key), policy)
    }

    /// Creates an unauthenticated client (device-flow bootstrap only).
    ///
    /// # Errors
    ///
    /// Same as [`Self::new`].
    pub fn anonymous(base_url: &str) -> Result<Self, ClientError> {
        Self::with_token(base_url, None, ClientRetryPolicy::default())
    }

    fn with_token(
        base_url: &str,
        api_key: Option<SecretString>,
        policy: ClientRetryPolicy,
    ) -> Result<Self, ClientError> {
        let mut parsed =
            Url::parse(base_url).map_err(|e| ClientError::InvalidUrl(e.to_string()))?;
        if !matches!(parsed.scheme(), "http" | "https") {
            return Err(ClientError::InvalidUrl(
                "base_url scheme must be http or https".to_owned(),
            ));
        }
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(ClientError::InvalidUrl(
                "base_url must not embed userinfo credentials".to_owned(),
            ));
        }
        // Ensure trailing slash so relative `Url::join` appends cleanly.
        if !parsed.path().ends_with('/') {
            let with_slash = format!("{}/", parsed.path());
            parsed.set_path(&with_slash);
        }

        let http = factory_egress::outbound_client(&factory_egress::ClientTimeouts {
            connect: policy.connect_timeout,
            total: None,
            read: None,
        })
        .build()
        .map_err(|e| ClientError::Config(e.to_string()))?;

        Ok(Self {
            http,
            base_url: parsed,
            api_key,
            policy,
        })
    }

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

    pub(crate) fn join_url(&self, rel_path: &str) -> Result<Url, ClientError> {
        self.base_url
            .join(rel_path)
            .map_err(|e| ClientError::InvalidUrl(e.to_string()))
    }

    pub(crate) async fn get_json<Resp: DeserializeOwned>(
        &self,
        rel_path: &str,
    ) -> Result<Resp, ClientError> {
        self.get_json_capped(rel_path, MAX_JSON_RESPONSE_BYTES)
            .await
    }

    pub(crate) async fn get_json_capped<Resp: DeserializeOwned>(
        &self,
        rel_path: &str,
        max_bytes: usize,
    ) -> Result<Resp, ClientError> {
        let url = self.join_url(rel_path)?;
        self.request_json_url_capped::<(), Resp>(Method::GET, &url, None, None, max_bytes)
            .await
    }

    pub(crate) async fn get_json_url<Resp: DeserializeOwned>(
        &self,
        url: &Url,
    ) -> Result<Resp, ClientError> {
        self.get_json_url_with_cap(url, MAX_LIST_RESPONSE_BYTES)
            .await
    }

    pub(crate) async fn get_json_url_with_cap<Resp: DeserializeOwned>(
        &self,
        url: &Url,
        max_bytes: usize,
    ) -> Result<Resp, ClientError> {
        self.request_json_url_capped::<(), Resp>(Method::GET, url, None, None, max_bytes)
            .await
    }

    pub(crate) async fn post_json<Req: Serialize + ?Sized, Resp: DeserializeOwned>(
        &self,
        rel_path: &str,
        idempotency_key: Option<&IdempotencyKey>,
        body: &Req,
    ) -> Result<Resp, ClientError> {
        self.request_json(Method::POST, rel_path, idempotency_key, Some(body))
            .await
    }

    pub(crate) async fn delete_empty(&self, rel_path: &str) -> Result<(), ClientError> {
        self.request_empty::<()>(Method::DELETE, rel_path, None, None)
            .await
    }

    pub(crate) async fn request_json<Req, Resp>(
        &self,
        method: Method,
        rel_path: &str,
        idempotency_key: Option<&IdempotencyKey>,
        body: Option<&Req>,
    ) -> Result<Resp, ClientError>
    where
        Req: Serialize + ?Sized,
        Resp: DeserializeOwned,
    {
        let url = self.join_url(rel_path)?;
        self.request_json_url_capped(method, &url, idempotency_key, body, MAX_JSON_RESPONSE_BYTES)
            .await
    }

    pub(crate) async fn post_raw_json<Resp: DeserializeOwned>(
        &self,
        rel_path: &str,
        headers: &[(&str, &str)],
        raw_body: Vec<u8>,
    ) -> Result<Resp, ClientError> {
        let url = self.join_url(rel_path)?;
        let headers = headers.to_vec();
        let (resp, _) = self
            .send_with_retry_status(Method::POST, &url, None, |builder| {
                let mut builder = builder.header(reqwest::header::CONTENT_TYPE, "application/json");
                for (name, value) in &headers {
                    builder = builder.header(*name, *value);
                }
                builder.body(raw_body.clone())
            })
            .await?;
        let status = resp.status();
        let bytes = factory_egress::read_body_capped(resp, MAX_JSON_RESPONSE_BYTES)
            .await
            .map_err(|e| map_body_error(MAX_JSON_RESPONSE_BYTES, e))?;
        if status.is_success() {
            Ok(serde_json::from_slice(&bytes)?)
        } else {
            Err(status_error(status, &Method::POST, &url, &bytes))
        }
    }

    pub(crate) async fn request_empty<Req>(
        &self,
        method: Method,
        rel_path: &str,
        idempotency_key: Option<&IdempotencyKey>,
        body: Option<&Req>,
    ) -> Result<(), ClientError>
    where
        Req: Serialize + ?Sized,
    {
        let url = self.join_url(rel_path)?;
        let _ = self
            .execute_with_retry(method, &url, idempotency_key, body)
            .await?;
        Ok(())
    }

    async fn request_json_url_capped<Req, Resp>(
        &self,
        method: Method,
        url: &Url,
        idempotency_key: Option<&IdempotencyKey>,
        body: Option<&Req>,
        max_bytes: usize,
    ) -> Result<Resp, ClientError>
    where
        Req: Serialize + ?Sized,
        Resp: DeserializeOwned,
    {
        let resp = self
            .execute_with_retry(method.clone(), url, idempotency_key, body)
            .await?;
        // `execute_with_retry` only returns a `404` as `Ok` for a `DELETE`
        // whose earlier attempt failed retryably; that body is a problem
        // document, not this call's success body, so decoding it would fail
        // with a misleading serde error. Report the unknown outcome instead.
        if resp.status() == StatusCode::NOT_FOUND {
            return Err(ClientError::RetryDeleteOutcomeUnknown {
                method: method.as_str().to_owned(),
                url: redacted_url(url),
            });
        }
        let bytes = factory_egress::read_body_capped(resp, max_bytes)
            .await
            .map_err(|e| map_body_error(max_bytes, e))?;
        Ok(serde_json::from_slice(&bytes)?)
    }

    pub(crate) async fn execute_with_retry<Req>(
        &self,
        method: Method,
        url: &Url,
        idempotency_key: Option<&IdempotencyKey>,
        body: Option<&Req>,
    ) -> Result<Response, ClientError>
    where
        Req: Serialize + ?Sized,
    {
        let (resp, saw_retryable_failure) = self
            .send_with_retry_status(method.clone(), url, idempotency_key, |builder| match body {
                Some(payload) => builder.json(payload),
                None => builder,
            })
            .await?;
        let status = resp.status();
        // An earlier attempt of this call failed retryably: a DELETE that
        // now answers 404 may be reporting its own earlier success.
        if status.is_success()
            || (status == StatusCode::NOT_FOUND
                && method == Method::DELETE
                && saw_retryable_failure)
        {
            return Ok(resp);
        }
        let bytes = factory_egress::read_body_capped(resp, MAX_JSON_RESPONSE_BYTES)
            .await
            .unwrap_or_default();
        Err(status_error(status, &method, url, &bytes))
    }

    /// The one request builder every send path goes through: auth and optional
    /// per-attempt timeout live here (including the SSE connector's, which
    /// passes `None` because `reqwest`'s timeout covers the whole response
    /// body), so a change to either is made once.
    pub(crate) fn base_request(
        &self,
        method: Method,
        url: &Url,
        idempotency_key: Option<&IdempotencyKey>,
        timeout: Option<Duration>,
    ) -> reqwest::RequestBuilder {
        let mut builder = self.http.request(method, url.clone());
        if let Some(timeout) = timeout {
            builder = builder.timeout(timeout);
        }
        if let Some(api_key) = &self.api_key {
            builder = builder.header(AUTHORIZATION, format!("Bearer {}", api_key.expose_secret()));
        }
        if let Some(key) = idempotency_key {
            builder = builder.header(IDEMPOTENCY_KEY_HEADER.as_str(), key.as_str());
        }
        builder
    }

    /// The single send path for every client request: builds each attempt
    /// with `build` over [`Self::base_request`], applies the retry/deadline
    /// policy, and returns the final response for any status together with
    /// whether an earlier attempt failed retryably. Callers map the status:
    /// [`Self::execute_with_retry`] for JSON paths (non-success becomes an
    /// error), or read the body themselves when a non-success status is an
    /// outcome (`convert`'s `422`). The one exception is a `409` whose body
    /// is read to classify an idempotency retry: a non-retryable one
    /// answers with its error here, which is the same error the callers
    /// would map the status to anyway.
    async fn send_with_retry_status(
        &self,
        method: Method,
        url: &Url,
        idempotency_key: Option<&IdempotencyKey>,
        build: impl Fn(reqwest::RequestBuilder) -> reqwest::RequestBuilder,
    ) -> Result<(Response, bool), ClientError> {
        let retry_allowed =
            method == Method::GET || method == Method::DELETE || idempotency_key.is_some();
        let max_attempts = if retry_allowed {
            self.policy.max_attempts.max(1)
        } else {
            1
        };
        let deadline = Instant::now() + self.policy.overall_deadline;
        let mut saw_retryable_failure = false;

        for attempt in 1..=max_attempts {
            let now = Instant::now();
            if now >= deadline {
                return Err(ClientError::DeadlineExceeded);
            }
            let remaining = deadline.saturating_duration_since(now);
            let attempt_timeout = self.policy.per_attempt_timeout.min(remaining);

            let req_builder = build(self.base_request(
                method.clone(),
                url,
                idempotency_key,
                Some(attempt_timeout),
            ));

            match req_builder.send().await {
                Ok(resp) if resp.status().is_success() => {
                    return Ok((resp, saw_retryable_failure));
                }
                Ok(resp) => {
                    let status = resp.status();
                    if status == StatusCode::NOT_FOUND
                        && method == Method::DELETE
                        && saw_retryable_failure
                    {
                        return Ok((resp, saw_retryable_failure));
                    }
                    let retry_after = parse_retry_after(&resp);
                    // Only a `409` needs its body to decide retryability
                    // (the idempotency-in-progress marker).
                    if status == StatusCode::CONFLICT {
                        let bytes = factory_egress::read_body_capped(resp, MAX_JSON_RESPONSE_BYTES)
                            .await
                            .unwrap_or_default();
                        let problem = serde_json::from_slice::<ProblemDetails>(&bytes).ok();
                        if !is_retryable_status(status, problem.as_ref()) {
                            return Err(status_error(status, &method, url, &bytes));
                        }
                        if attempt == max_attempts {
                            return Err(status_error(status, &method, url, &bytes));
                        }
                        saw_retryable_failure = true;
                        let delay =
                            retry_after.unwrap_or_else(|| self.policy.backoff_delay(attempt));
                        if !sleep_within_deadline(delay, deadline).await {
                            return Err(status_error(status, &method, url, &bytes));
                        }
                        continue;
                    }
                    if is_retryable_status(status, None) && attempt < max_attempts {
                        saw_retryable_failure = true;
                        let delay =
                            retry_after.unwrap_or_else(|| self.policy.backoff_delay(attempt));
                        if !sleep_within_deadline(delay, deadline).await {
                            let bytes =
                                factory_egress::read_body_capped(resp, MAX_JSON_RESPONSE_BYTES)
                                    .await
                                    .unwrap_or_default();
                            return Err(status_error(status, &method, url, &bytes));
                        }
                        continue;
                    }
                    return Ok((resp, saw_retryable_failure));
                }
                Err(err) => {
                    // Only retry transient connect/timeout errors — never
                    // `err.is_request()`, which also fires for deterministic
                    // TLS verification and request-building failures.
                    let is_retryable = err.is_timeout() || err.is_connect();
                    if is_retryable && attempt < max_attempts {
                        saw_retryable_failure = true;
                        let delay = self.policy.backoff_delay(attempt);
                        if !sleep_within_deadline(delay, deadline).await {
                            return Err(ClientError::Transport(err));
                        }
                        continue;
                    }
                    return Err(ClientError::Transport(err));
                }
            }
        }

        Err(ClientError::DeadlineExceeded)
    }
}

/// The error for a non-success response with `body`.
pub(crate) fn status_error(
    status: StatusCode,
    method: &Method,
    url: &Url,
    body: &[u8],
) -> ClientError {
    match serde_json::from_slice::<ProblemDetails>(body) {
        Ok(problem) => ClientError::Api {
            status,
            method: method.as_str().to_owned(),
            url: redacted_url(url),
            problem: Box::new(problem),
        },
        Err(_) => ClientError::UnexpectedStatus {
            status,
            method: method.as_str().to_owned(),
            url: redacted_url(url),
            body: summarize_body(body),
        },
    }
}

/// URL for error messages: userinfo stripped so credentials never leak via errors.
pub(crate) fn redacted_url(url: &Url) -> String {
    let mut clean = url.clone();
    if clean.set_username("").is_err() {
        return url.to_string();
    }
    if clean.set_password(None).is_err() {
        return url.to_string();
    }
    clean.to_string()
}

/// Bounds a non-problem response body for inclusion in an error message.
pub(crate) fn summarize_body(bytes: &[u8]) -> String {
    const MAX_BODY_CHARS: usize = 512;
    if bytes.is_empty() {
        return "<empty body>".to_owned();
    }
    let text = String::from_utf8_lossy(bytes);
    if text.chars().count() <= MAX_BODY_CHARS {
        return text.into_owned();
    }
    let truncated: String = text.chars().take(MAX_BODY_CHARS).collect();
    format!("{truncated}… (truncated)")
}

fn is_retryable_status(status: StatusCode, problem: Option<&ProblemDetails>) -> bool {
    if matches!(
        status,
        StatusCode::TOO_MANY_REQUESTS
            | StatusCode::BAD_GATEWAY
            | StatusCode::SERVICE_UNAVAILABLE
            | StatusCode::GATEWAY_TIMEOUT
    ) {
        return true;
    }
    if status == StatusCode::CONFLICT
        && let Some(p) = problem
        && p.error_type == IDEMPOTENCY_IN_PROGRESS_URN
    {
        return true;
    }
    false
}

pub(crate) fn parse_retry_after(resp: &Response) -> Option<Duration> {
    let raw = resp.headers().get(RETRY_AFTER)?.to_str().ok()?.trim();
    let secs = raw.parse::<u64>().ok()?;
    Some(Duration::from_secs(secs))
}

async fn sleep_within_deadline(delay: Duration, deadline: Instant) -> bool {
    let now = Instant::now();
    if now >= deadline {
        return false;
    }
    let remaining = deadline.saturating_duration_since(now);
    if delay >= remaining {
        return false;
    }
    if !delay.is_zero() {
        tokio::time::sleep(delay).await;
    }
    Instant::now() < deadline
}

/// Maps the shared capped-reader failure onto [`ClientError`].
pub(crate) fn map_body_error(max_bytes: usize, err: factory_egress::BodyReadError) -> ClientError {
    match err {
        factory_egress::BodyReadError::TooLarge => ClientError::ResponseTooLarge { max_bytes },
        factory_egress::BodyReadError::Failed(e) => ClientError::Transport(e),
    }
}
