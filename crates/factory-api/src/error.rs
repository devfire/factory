use std::fmt;

use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use factory_core::error::StoreError;
use serde::{Deserialize, Serialize};
use tracing::error;
use utoipa::ToSchema;

/// RFC 9457 Problem Details response body (`application/problem+json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ProblemDetails {
    /// Stable URN identifying the error category.
    #[serde(rename = "type")]
    pub error_type: String,
    /// Short, human-readable summary of the error type.
    pub title: String,
    /// HTTP status code.
    pub status: u16,
    /// Human-readable explanation specific to this occurrence.
    pub detail: String,
    /// Correlating request ID when available.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
}

impl fmt::Display for ProblemDetails {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.title, self.detail)?;
        write!(f, " [type={}, status={}", self.error_type, self.status)?;
        if let Some(request_id) = &self.request_id {
            write!(f, ", request_id={request_id}")?;
        }
        write!(f, "]")
    }
}

/// Request ID stored in request extensions by middleware.
#[derive(Debug, Clone)]
pub struct RequestId(pub String);

/// Control-plane HTTP error that renders as RFC 9457 `application/problem+json`.
#[derive(Debug)]
pub struct ApiError {
    pub status: StatusCode,
    pub error_type: &'static str,
    pub title: &'static str,
    pub detail: String,
    pub request_id: Option<String>,
    pub retry_after_secs: Option<u64>,
    pub www_authenticate_bearer: bool,
}

impl ApiError {
    #[must_use]
    pub fn bad_request(detail: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            error_type: "urn:factory:error:bad-request",
            title: "Bad Request",
            detail: detail.into(),
            request_id: None,
            retry_after_secs: None,
            www_authenticate_bearer: false,
        }
    }

    #[must_use]
    pub fn unauthorized(detail: impl Into<String>) -> Self {
        Self {
            status: StatusCode::UNAUTHORIZED,
            error_type: "urn:factory:error:unauthorized",
            title: "Unauthorized",
            detail: detail.into(),
            request_id: None,
            retry_after_secs: None,
            www_authenticate_bearer: true,
        }
    }

    #[must_use]
    pub fn forbidden(detail: impl Into<String>) -> Self {
        Self {
            status: StatusCode::FORBIDDEN,
            error_type: "urn:factory:error:forbidden",
            title: "Forbidden",
            detail: detail.into(),
            request_id: None,
            retry_after_secs: None,
            www_authenticate_bearer: false,
        }
    }

    #[must_use]
    pub fn not_found(detail: impl Into<String>) -> Self {
        Self {
            status: StatusCode::NOT_FOUND,
            error_type: "urn:factory:error:not-found",
            title: "Not Found",
            detail: detail.into(),
            request_id: None,
            retry_after_secs: None,
            www_authenticate_bearer: false,
        }
    }

    #[must_use]
    pub fn unprocessable(detail: impl Into<String>) -> Self {
        Self {
            status: StatusCode::UNPROCESSABLE_ENTITY,
            error_type: "urn:factory:error:validation-failed",
            title: "Unprocessable Entity",
            detail: detail.into(),
            request_id: None,
            retry_after_secs: None,
            www_authenticate_bearer: false,
        }
    }

    #[must_use]
    pub fn service_unavailable(detail: impl Into<String>) -> Self {
        Self {
            status: StatusCode::SERVICE_UNAVAILABLE,
            error_type: "urn:factory:error:service-unavailable",
            title: "Service Unavailable",
            detail: detail.into(),
            request_id: None,
            retry_after_secs: None,
            www_authenticate_bearer: false,
        }
    }

    #[must_use]
    pub fn with_request_id(mut self, request_id: Option<String>) -> Self {
        self.request_id = request_id;
        self
    }

    // Cohesive exhaustive StoreError-to-HTTP mapping; splitting the match would scatter one conversion.
    #[allow(clippy::too_many_lines)]
    #[must_use]
    pub fn from_store(err: StoreError, request_id: Option<String>) -> Self {
        let mut api_err = match err {
            StoreError::RunNotFound(id) => Self::not_found(format!("workflow run {id} not found")),
            StoreError::TaskNotFound(id) => {
                Self::not_found(format!("workflow task {id} not found"))
            }
            StoreError::ApprovalNotFound(id) => {
                Self::not_found(format!("approval request {id} not found"))
            }
            StoreError::ArtifactNotFound(id) => Self::not_found(format!("artifact {id} not found")),
            StoreError::WorkflowNotFound(id) => Self::not_found(format!("workflow {id} not found")),
            StoreError::LlmProviderNotFound(id) => {
                Self::not_found(format!("LLM provider connection {id} not found"))
            }
            StoreError::LlmProviderConflict { reason } => Self {
                status: StatusCode::CONFLICT,
                error_type: "urn:factory:error:llm-provider-conflict",
                title: "LLM Provider Conflict",
                detail: reason,
                request_id: None,
                retry_after_secs: None,
                www_authenticate_bearer: false,
            },
            StoreError::WorkflowRevisionNotFound {
                workflow_id,
                revision,
            } => Self::not_found(format!(
                "workflow {workflow_id} revision {revision} not found"
            )),
            StoreError::WorkflowNameConflict { name } => Self {
                status: StatusCode::CONFLICT,
                error_type: "urn:factory:error:workflow-name-conflict",
                title: "Workflow Name Conflict",
                detail: format!("an active workflow named `{name}` already exists"),
                request_id: None,
                retry_after_secs: None,
                www_authenticate_bearer: false,
            },
            StoreError::WorkflowRevisionConflict {
                workflow_id,
                expected,
                actual,
            } => Self {
                status: StatusCode::CONFLICT,
                error_type: "urn:factory:error:workflow-revision-conflict",
                title: "Workflow Revision Conflict",
                detail: format!(
                    "workflow {workflow_id} revision conflict: expected {expected}, actual {actual}"
                ),
                request_id: None,
                retry_after_secs: None,
                www_authenticate_bearer: false,
            },
            StoreError::WorkflowArchived(id) => Self {
                status: StatusCode::CONFLICT,
                error_type: "urn:factory:error:workflow-archived",
                title: "Workflow Archived",
                detail: format!("workflow {id} is archived and cannot be modified or executed"),
                request_id: None,
                retry_after_secs: None,
                www_authenticate_bearer: false,
            },
            StoreError::Forbidden { reason } => Self::forbidden(reason),
            StoreError::WorkflowNameMismatch {
                workflow_id,
                expected,
                actual,
            } => Self::unprocessable(format!(
                "workflow {workflow_id} name is immutable: expected `{expected}`, got `{actual}`"
            )),
            StoreError::IdempotencyConflict { .. } => Self {
                status: StatusCode::CONFLICT,
                error_type: "urn:factory:error:idempotency-conflict",
                title: "Idempotency Conflict",
                detail: "idempotency key reused with a different request payload".to_owned(),
                request_id: None,
                retry_after_secs: None,
                www_authenticate_bearer: false,
            },
            StoreError::IdempotencyInProgress { .. } => Self {
                status: StatusCode::CONFLICT,
                error_type: "urn:factory:error:idempotency-in-progress",
                title: "Idempotency In Progress",
                detail: "a request with this idempotency key is currently in progress".to_owned(),
                request_id: None,
                retry_after_secs: Some(1),
                www_authenticate_bearer: false,
            },
            StoreError::InvalidTransition { reason } => Self {
                status: StatusCode::CONFLICT,
                error_type: "urn:factory:error:invalid-transition",
                title: "Invalid State Transition",
                detail: reason,
                request_id: None,
                retry_after_secs: None,
                www_authenticate_bearer: false,
            },
            StoreError::StaleLease { .. } => Self {
                status: StatusCode::CONFLICT,
                error_type: "urn:factory:error:stale-lease",
                title: "Stale Lease",
                detail: "concurrent modification conflict".to_owned(),
                request_id: None,
                retry_after_secs: None,
                www_authenticate_bearer: false,
            },
            StoreError::BudgetExceeded { reason } => Self {
                status: StatusCode::UNPROCESSABLE_ENTITY,
                error_type: "urn:factory:error:budget-exceeded",
                title: "Budget Exceeded",
                detail: reason,
                request_id: None,
                retry_after_secs: None,
                www_authenticate_bearer: false,
            },
            StoreError::Domain(domain_err) => Self::unprocessable(domain_err.to_string()),
            StoreError::Decode {
                entity,
                message,
                source,
            } => {
                error!(
                    error.entity = entity,
                    error.message = %message,
                    error.source = ?source,
                    request_id = request_id.as_deref().unwrap_or(""),
                    "storage row decode error"
                );
                Self {
                    status: StatusCode::INTERNAL_SERVER_ERROR,
                    error_type: "urn:factory:error:internal",
                    title: "Internal Server Error",
                    detail: "an internal storage error occurred".to_owned(),
                    request_id: None,
                    retry_after_secs: None,
                    www_authenticate_bearer: false,
                }
            }
            StoreError::Backend { message, source } => {
                error!(
                    error.message = %message,
                    error.source = ?source,
                    request_id = request_id.as_deref().unwrap_or(""),
                    "storage backend error"
                );
                Self {
                    status: StatusCode::INTERNAL_SERVER_ERROR,
                    error_type: "urn:factory:error:internal",
                    title: "Internal Server Error",
                    detail: "an internal storage error occurred".to_owned(),
                    request_id: None,
                    retry_after_secs: None,
                    www_authenticate_bearer: false,
                }
            }
            other => {
                error!(
                    error = %other,
                    request_id = request_id.as_deref().unwrap_or(""),
                    "unhandled store error variant"
                );
                Self {
                    status: StatusCode::INTERNAL_SERVER_ERROR,
                    error_type: "urn:factory:error:internal",
                    title: "Internal Server Error",
                    detail: "an internal error occurred".to_owned(),
                    request_id: None,
                    retry_after_secs: None,
                    www_authenticate_bearer: false,
                }
            }
        };
        api_err.request_id = request_id;
        api_err
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let problem = ProblemDetails {
            error_type: self.error_type.to_owned(),
            title: self.title.to_owned(),
            status: self.status.as_u16(),
            detail: self.detail,
            request_id: self.request_id,
        };

        let body = serde_json::to_vec(&problem)
            .unwrap_or_else(|_| b"{\"type\":\"urn:factory:error:internal\",\"title\":\"Internal Server Error\",\"status\":500,\"detail\":\"error serialization failed\"}".to_vec());

        let mut response = (self.status, body).into_response();
        response.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/problem+json"),
        );

        if let Some(secs) = self.retry_after_secs
            && let Ok(val) = HeaderValue::from_str(&secs.to_string())
        {
            response.headers_mut().insert(header::RETRY_AFTER, val);
        }

        if self.www_authenticate_bearer {
            response
                .headers_mut()
                .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
        }

        response
    }
}
