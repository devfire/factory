mod runs;
mod transport;

pub(crate) use transport::{
    map_body_error, parse_retry_after, redacted_url, status_error, summarize_body,
};

use std::fmt;
use std::time::Duration;

use factory_core::model::MAX_ARTIFACT_BYTES;
use reqwest::StatusCode;
use secrecy::SecretString;
use thiserror::Error;
use url::Url;
use uuid::Uuid;

use crate::dto::{ConvertWorkflowApiResponse, WorkflowDraftProblem};
use crate::error::ProblemDetails;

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
}
