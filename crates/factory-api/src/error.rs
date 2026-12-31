use std::fmt;

use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use factory_core::error::{
    IdentityStoreError, IntakeStoreError, LlmProviderStoreError, McpStoreError,
    RepositoryStoreError, RunStoreError, SharedStoreError, SkillStoreError, StoreError,
};
use serde::{Deserialize, Serialize};
use tracing::error;
use utoipa::ToSchema;

use crate::auth_service::AuthError;
use crate::dto::ValidationError;

/// Media type of every error body this API emits.
pub(crate) const PROBLEM_JSON: &str = "application/problem+json";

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
    pub fn new(
        status: StatusCode,
        error_type: &'static str,
        title: &'static str,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            status,
            error_type,
            title,
            detail: detail.into(),
            request_id: None,
            retry_after_secs: None,
            www_authenticate_bearer: false,
        }
    }

    #[must_use]
    pub fn bad_request(detail: impl Into<String>) -> Self {
        Self::new(
            StatusCode::BAD_REQUEST,
            "urn:factory:error:bad-request",
            "Bad Request",
            detail,
        )
    }

    #[must_use]
    pub fn unauthorized(detail: impl Into<String>) -> Self {
        let mut err = Self::new(
            StatusCode::UNAUTHORIZED,
            "urn:factory:error:unauthorized",
            "Unauthorized",
            detail,
        );
        err.www_authenticate_bearer = true;
        err
    }

    #[must_use]
    pub fn too_many_requests(detail: impl Into<String>) -> Self {
        Self::new(
            StatusCode::TOO_MANY_REQUESTS,
            "urn:factory:error:rate-limited",
            "Too Many Requests",
            detail,
        )
    }

    #[must_use]
    pub fn forbidden(detail: impl Into<String>) -> Self {
        Self::new(
            StatusCode::FORBIDDEN,
            "urn:factory:error:forbidden",
            "Forbidden",
            detail,
        )
    }

    #[must_use]
    pub fn not_found(detail: impl Into<String>) -> Self {
        Self::new(
            StatusCode::NOT_FOUND,
            "urn:factory:error:not-found",
            "Not Found",
            detail,
        )
    }

    #[must_use]
    pub fn conflict(
        error_type: &'static str,
        title: &'static str,
        detail: impl Into<String>,
    ) -> Self {
        Self::new(StatusCode::CONFLICT, error_type, title, detail)
    }

    #[must_use]
    pub fn method_not_allowed(detail: impl Into<String>) -> Self {
        Self::new(
            StatusCode::METHOD_NOT_ALLOWED,
            "urn:factory:error:method-not-allowed",
            "Method Not Allowed",
            detail,
        )
    }

    #[must_use]
    pub fn unprocessable(detail: impl Into<String>) -> Self {
        Self::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "urn:factory:error:validation-failed",
            "Unprocessable Entity",
            detail,
        )
    }

    #[must_use]
    pub fn internal(detail: impl Into<String>) -> Self {
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "urn:factory:error:internal",
            "Internal Server Error",
            detail,
        )
    }

    #[must_use]
    pub fn service_unavailable(detail: impl Into<String>) -> Self {
        Self::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "urn:factory:error:service-unavailable",
            "Service Unavailable",
            detail,
        )
    }

    #[must_use]
    pub fn with_request_id(mut self, request_id: Option<String>) -> Self {
        self.request_id = request_id;
        self
    }

    #[must_use]
    pub fn with_retry_after(mut self, secs: u64) -> Self {
        self.retry_after_secs = Some(secs);
        self
    }

    #[must_use]
    #[allow(clippy::too_many_lines)]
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
            StoreError::IdentityNotFound(what) => Self::not_found(format!("{what} not found")),
            StoreError::IdentityConflict { reason } => Self::conflict(
                "urn:factory:error:identity-conflict",
                "Identity Conflict",
                reason,
            ),
            StoreError::TenantNotFound(tenant) => {
                Self::not_found(format!("tenant `{tenant}` not found"))
            }
            StoreError::RepositoryNotFound(id) => {
                Self::not_found(format!("repository {id} not found"))
            }
            StoreError::ForgeConnectionNotFound(id) => {
                Self::not_found(format!("forge connection {id} not found"))
            }
            StoreError::RepositoryConflict { reason } => Self::conflict(
                "urn:factory:error:repository-conflict",
                "Repository Conflict",
                reason,
            ),
            StoreError::InvalidRepositoryRequest { reason }
            | StoreError::InvalidIntakeRequest { reason } => Self::unprocessable(reason),
            StoreError::WorkItemNotFound(id) => {
                Self::not_found(format!("work item {id} not found"))
            }
            StoreError::WorkItemConflict { reason } => Self::conflict(
                "urn:factory:error:work-item-conflict",
                "Work Item Conflict",
                reason,
            ),
            StoreError::IntakeRuleNotFound(id) => {
                Self::not_found(format!("intake rule {id} not found"))
            }
            StoreError::IntakeRuleConflict { reason } => Self::conflict(
                "urn:factory:error:intake-rule-conflict",
                "Intake Rule Conflict",
                reason,
            ),
            StoreError::ScheduleNotFound(id) => Self::not_found(format!("schedule {id} not found")),
            StoreError::ScheduleConflict { reason } => Self::conflict(
                "urn:factory:error:schedule-conflict",
                "Schedule Conflict",
                reason,
            ),
            StoreError::LlmProviderConflict { reason } => Self::conflict(
                "urn:factory:error:llm-provider-conflict",
                "LLM Provider Conflict",
                reason,
            ),
            StoreError::WorkflowRevisionNotFound {
                workflow_id,
                revision,
            } => Self::not_found(format!(
                "workflow {workflow_id} revision {revision} not found"
            )),
            StoreError::WorkflowNameConflict { name } => Self::conflict(
                "urn:factory:error:workflow-name-conflict",
                "Workflow Name Conflict",
                format!("an active workflow named `{name}` already exists"),
            ),
            StoreError::WorkflowRevisionConflict {
                workflow_id,
                expected,
                actual,
            } => Self::conflict(
                "urn:factory:error:workflow-revision-conflict",
                "Workflow Revision Conflict",
                format!(
                    "workflow {workflow_id} revision conflict: expected {expected}, actual {actual}"
                ),
            ),
            StoreError::WorkflowArchived(id) => Self::conflict(
                "urn:factory:error:workflow-archived",
                "Workflow Archived",
                format!("workflow {id} is archived and cannot be modified or executed"),
            ),
            StoreError::Forbidden { reason } => Self::forbidden(reason),
            StoreError::UnknownTraceDestinations { names } => {
                Self::unprocessable(format!("trace destinations not found: {names}"))
            }
            StoreError::WorkflowNameMismatch {
                workflow_id,
                expected,
                actual,
            } => Self::unprocessable(format!(
                "workflow {workflow_id} name is immutable: expected `{expected}`, got `{actual}`"
            )),
            StoreError::IdempotencyConflict { .. } => Self::conflict(
                "urn:factory:error:idempotency-conflict",
                "Idempotency Conflict",
                "idempotency key reused with a different request payload",
            ),
            StoreError::IdempotencyInProgress { .. } => Self::conflict(
                "urn:factory:error:idempotency-in-progress",
                "Idempotency In Progress",
                "a request with this idempotency key is currently in progress",
            )
            .with_retry_after(1),
            StoreError::InvalidTransition { reason } => Self::conflict(
                "urn:factory:error:invalid-transition",
                "Invalid State Transition",
                reason,
            ),
            StoreError::InvalidData { message } => {
                error!(
                    error.message = %message,
                    request_id = request_id.as_deref().unwrap_or(""),
                    "storage rejected invalid data"
                );
                Self::new(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "urn:factory:error:invalid-data",
                    "Invalid Data",
                    "the request contains values that cannot be stored",
                )
            }
            StoreError::StaleLease { .. } => Self::conflict(
                "urn:factory:error:stale-lease",
                "Stale Lease",
                "concurrent modification conflict",
            ),
            StoreError::BudgetExceeded { reason } => Self::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "urn:factory:error:budget-exceeded",
                "Budget Exceeded",
                reason,
            ),
            StoreError::SkillNotFound(_) => Self::new(
                StatusCode::NOT_FOUND,
                "urn:factory:error:skill-not-found",
                "Skill Not Found",
                "the requested skill does not exist",
            ),
            StoreError::SkillNameConflict { name } => Self::conflict(
                "urn:factory:error:skill-name-conflict",
                "Skill Name Conflict",
                format!("a skill named `{name}` already exists"),
            ),
            StoreError::InvalidSkill { reason } | StoreError::InvalidMcpServer { reason } => {
                Self::unprocessable(reason)
            }
            StoreError::McpServerNotFound(id) => {
                Self::not_found(format!("MCP server {id} not found"))
            }
            StoreError::McpServerNameConflict { name } => Self::conflict(
                "urn:factory:error:mcp-server-conflict",
                "MCP Server Conflict",
                format!("an MCP server named `{name}` already exists"),
            ),
            StoreError::McpServerNotConnected(id) => {
                Self::unprocessable(format!("MCP server {id} is not connected"))
            }
            StoreError::McpServerConfigChanged(id) => Self::conflict(
                "urn:factory:error:mcp-server-conflict",
                "MCP Server Conflict",
                format!("MCP server {id} was reconfigured while its login was in progress"),
            ),
            StoreError::McpServerNotBound(id) => {
                Self::unprocessable(format!("MCP server {id} is not bound to this workflow"))
            }
            StoreError::McpToolOutsideBindingCeiling { tool } => Self::unprocessable(format!(
                "tool `{tool}` is outside the workflow binding ceiling"
            )),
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
                Self::internal("an internal storage error occurred")
            }
            StoreError::Backend { message, source } => {
                error!(
                    error.message = %message,
                    error.source = ?source,
                    request_id = request_id.as_deref().unwrap_or(""),
                    "storage backend error"
                );
                Self::internal("an internal storage error occurred")
            }
        };
        api_err.request_id = request_id;
        api_err
    }
}

impl From<StoreError> for ApiError {
    fn from(err: StoreError) -> Self {
        Self::from_store(err, None)
    }
}

macro_rules! api_from_area {
    ($($ty:ty),* $(,)?) => {
        $(
            impl From<$ty> for ApiError {
                fn from(err: $ty) -> Self {
                    Self::from_store(StoreError::from(err), None)
                }
            }
        )*
    };
}

api_from_area!(
    IdentityStoreError,
    RepositoryStoreError,
    IntakeStoreError,
    RunStoreError,
    LlmProviderStoreError,
    SkillStoreError,
    McpStoreError,
    SharedStoreError
);

impl From<AuthError> for ApiError {
    fn from(err: AuthError) -> Self {
        match err {
            AuthError::Unauthenticated => Self::unauthorized("invalid or expired session token"),
            AuthError::TenantNotFound => Self::not_found("tenant not found"),
            AuthError::InvalidUserCode => Self::bad_request(err.to_string()),
            AuthError::InvalidCredentials => Self::unauthorized(err.to_string()),
            AuthError::ExpiryOutOfRange => Self::internal(err.to_string()),
            AuthError::Store(err) => err.into(),
        }
    }
}

impl From<ValidationError> for ApiError {
    fn from(err: ValidationError) -> Self {
        Self::unprocessable(err.to_string())
    }
}

impl From<factory_core::error::DomainError> for ApiError {
    fn from(err: factory_core::error::DomainError) -> Self {
        Self::unprocessable(err.to_string())
    }
}

pub(crate) fn serialize_problem_details(problem: &ProblemDetails) -> Vec<u8> {
    serde_json::to_vec(problem).unwrap_or_else(|_| {
        b"{\"type\":\"urn:factory:error:internal\",\"title\":\"Internal Server Error\",\"status\":500,\"detail\":\"error serialization failed\"}".to_vec()
    })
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

        let body = serialize_problem_details(&problem);
        let mut response = (self.status, body).into_response();
        response
            .headers_mut()
            .insert(header::CONTENT_TYPE, HeaderValue::from_static(PROBLEM_JSON));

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

        if problem.request_id.is_none() {
            response.extensions_mut().insert(problem);
        }

        response
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use factory_core::ids::{RepositoryId, WorkflowId};
    use uuid::Uuid;

    fn shape(err: impl Into<ApiError>) -> (StatusCode, &'static str, String) {
        let api_err = err.into();
        (api_err.status, api_err.error_type, api_err.detail)
    }

    #[test]
    fn shared_entity_variants_map_to_identical_http_errors_across_areas() {
        let wf = WorkflowId::new();
        assert_eq!(
            shape(RunStoreError::WorkflowNotFound(wf)),
            shape(IntakeStoreError::WorkflowNotFound(wf))
        );
        assert_eq!(
            shape(RunStoreError::WorkflowNotFound(wf)),
            shape(LlmProviderStoreError::WorkflowNotFound(wf))
        );
        assert_eq!(
            shape(RunStoreError::WorkflowNotFound(wf)),
            shape(McpStoreError::WorkflowNotFound(wf))
        );
        assert_eq!(
            shape(RunStoreError::WorkflowArchived(wf)),
            shape(IntakeStoreError::WorkflowArchived(wf))
        );

        let repo = RepositoryId::new();
        assert_eq!(
            shape(RepositoryStoreError::RepositoryNotFound(repo)),
            shape(RunStoreError::RepositoryNotFound(repo))
        );
        assert_eq!(
            shape(RepositoryStoreError::RepositoryNotFound(repo)),
            shape(IntakeStoreError::RepositoryNotFound(repo))
        );
        assert_eq!(
            shape(RepositoryStoreError::InvalidRepositoryRequest {
                reason: "bad repo".to_owned(),
            }),
            shape(RunStoreError::InvalidRepositoryRequest {
                reason: "bad repo".to_owned(),
            })
        );

        let id = Uuid::from_u128(42);
        assert_eq!(
            shape(LlmProviderStoreError::LlmProviderNotFound(id)),
            shape(RunStoreError::LlmProviderNotFound(id))
        );
        assert_eq!(
            shape(LlmProviderStoreError::LlmProviderConflict {
                reason: "dup kind".to_owned(),
            }),
            shape(RunStoreError::LlmProviderConflict {
                reason: "dup kind".to_owned(),
            })
        );
        assert_eq!(
            shape(McpStoreError::McpServerNotFound(id)),
            shape(RunStoreError::McpServerNotFound(id))
        );
        assert_eq!(
            shape(McpStoreError::McpServerNotConnected(id)),
            shape(RunStoreError::McpServerNotConnected(id))
        );
        assert_eq!(
            shape(McpStoreError::McpToolOutsideBindingCeiling {
                tool: "write".to_owned(),
            }),
            shape(RunStoreError::McpToolOutsideBindingCeiling {
                tool: "write".to_owned(),
            })
        );
        assert_eq!(
            shape(SkillStoreError::InvalidSkill {
                reason: "unknown skill".to_owned(),
            }),
            shape(RunStoreError::InvalidSkill {
                reason: "unknown skill".to_owned(),
            })
        );
    }
}
