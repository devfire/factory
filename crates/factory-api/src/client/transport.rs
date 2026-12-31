//! HTTP transport, retry/deadline loop, and response error mapping for [`FactoryClient`].

use std::time::Duration;

use factory_core::ids::IdempotencyKey;
use reqwest::header::{AUTHORIZATION, RETRY_AFTER};
use reqwest::{Method, Response, StatusCode};
use secrecy::ExposeSecret;
use serde::Serialize;
use serde::de::DeserializeOwned;
use tokio::time::Instant;
use url::Url;

use super::{
    ClientError, FactoryClient, IDEMPOTENCY_IN_PROGRESS_URN, MAX_JSON_RESPONSE_BYTES,
    MAX_LIST_RESPONSE_BYTES,
};
use crate::error::ProblemDetails;
use crate::middleware::IDEMPOTENCY_KEY_HEADER;

impl FactoryClient {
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
    pub(super) async fn send_with_retry_status(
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
