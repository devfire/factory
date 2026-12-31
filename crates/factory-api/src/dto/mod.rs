mod auth;
mod enums;
mod identity;
mod identity_admin;
mod intake_rules;
mod live_output;
mod llm;
pub mod mcp;
mod oauth;
mod repo_url;
mod repositories;
mod requests;
mod responses;
mod schedules;
mod schema;
mod skills;
mod task_logs;
mod trace_destinations;
mod traces;
pub mod webhooks;
mod work_items;
mod workflows;

/// Deserializes Option of Option patch fields so an explicit JSON null means
/// clear (Some(None)) instead of collapsing to the absent-field outer None
/// (the stock derive behavior). Serde patch pattern: outer None = absent,
/// Some(None) = explicit null clear.
#[allow(clippy::option_option)]
pub(crate) fn double_option<'de, D, T>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::Deserialize<'de>,
{
    <Option<T> as serde::Deserialize>::deserialize(deserializer).map(Some)
}

/// Deserializes a patch field that cannot be cleared: an explicit JSON
/// null is refused, so it cannot be silently read as no change.
/// Only called when the field is present; absent fields use the default.
pub(crate) fn non_null_option<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::Deserialize<'de>,
{
    <Option<T> as serde::Deserialize>::deserialize(deserializer)?
        .map(Some)
        .ok_or_else(|| {
            serde::de::Error::custom(
                "null is not allowed for this field; omit it to leave it unchanged",
            )
        })
}

/// Deserializes a required field so an explicit JSON `null` fails as a
/// data error (`422`) even for enums where `serde_json` otherwise reports
/// a syntax error (`400`).
pub(crate) fn non_null_value<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::Deserialize<'de>,
{
    <Option<T> as serde::Deserialize>::deserialize(deserializer)?
        .ok_or_else(|| serde::de::Error::custom("null is not allowed for this field"))
}

pub use auth::{
    DeviceCodeResponse, DeviceErrorCode, DeviceErrorResponse, DeviceTokenRequest,
    DeviceTokenResponse, TenantListResponse, TenantMembershipDto, TenantSwitchRequest,
    TenantSwitchResponse, TokenType,
};
pub use enums::{
    ApprovalStatusDto, AttemptErrorKindDto, AttemptStatusDto, HealthStatusDto,
    IdempotencyPolicyDto, McpAuthModeDto, McpAuthStatusDto, McpTransportDto, TaskStatusDto,
    TenantRoleDto,
};
pub use identity::{
    DEFAULT_MEMBERSHIP_AUDIT_LIMIT, MAX_MEMBERSHIP_AUDIT_LIMIT, MeResponse,
    MembershipAuditEventResponse, MembershipAuditListResponse, RevokeSessionsResponse,
};
pub use identity_admin::{
    AddTenantMemberRequest, ChangePasswordRequest, CreateLocalUserRequest, IdentityProviderDto,
    LocalTokenRequest, LocalUserListResponse, LocalUserResponse, RemoveTenantMemberResponse,
    SetLocalPasswordRequest, TenantMemberListResponse, TenantMemberResponse,
    UpdateTenantMemberRequest,
};
pub use intake_rules::{
    CreateIntakeRuleRequest, IntakeRuleListResponse, IntakeRuleResponse, TriggerFilterDto,
    TriggerKindDto, UpdateIntakeRuleRequest,
};
pub use llm::{
    DisconnectLlmProviderResponse, EnrollLlmProviderRequest, LlmProviderBindingResponse,
    LlmProviderListResponse, LlmProviderResponse, MAX_DISPLAY_NAME_BYTES, PatchLlmProviderRequest,
    ReplaceWorkflowLlmBindingsRequest, WorkflowLlmBindingsResponse, json_contains_nul,
};
pub use mcp::{
    BindMcpServerRequest, ClearMcpOAuthResponse, CreateMcpServerRequest, DeleteMcpServerResponse,
    MAX_MCP_OAUTH_FIELD_BYTES, McpBindingInput, McpBindingResponse, McpOAuthMetadataResponse,
    McpServerListResponse, McpServerResponse, PatchMcpServerRequest,
    ReplaceWorkflowMcpBindingsRequest, WorkflowMcpBindingsResponse,
};
pub use schedules::{
    CreateScheduleRequest, MisfirePolicyDto, OverlapPolicyDto, ScheduleFiringOutcomeDto,
    ScheduleFiringResponse, ScheduleListResponse, ScheduleResponse, UpdateScheduleRequest,
};
pub use skills::{
    CreateSkillApiRequest, ParseSkillApiRequest, ParsedSkillResponse, PatchSkillApiRequest,
    SkillListResponse, SkillResponse,
};
pub use trace_destinations::{
    CreateTraceDestinationRequest, JsonWebKey, JsonWebKeySet, OpenIdConfiguration,
    RequeueTraceExportsResponse, TraceAuthRequest, TraceAuthTypeDto, TraceDestinationListResponse,
    TraceDestinationResponse, UpdateTraceDestinationRequest,
};
pub use traces::{
    AttemptTraceResponse, ModelTotalResponse, PromptRevisionResponse, PutTraceSettingsRequest,
    RUN_SPAN_EVENT, RUN_TRACE_TOTALS_EVENT, SpanDetailDto, SpanListResponse, SpanResponse,
    SpanSourceDto, SpanStatusDto, TokenCountsDto, TraceNodeKindDto, TraceNodeResponse,
    TraceResponse, TraceRevisionsResponse, TraceSettingsResponse, TraceSkillResponse,
    TraceTotalsEventResponse, TraceTotalsResponse,
};
pub use webhooks::{WebhookAckResponse, WebhookOutcomeDto};
pub(crate) use work_items::validate_work_item_text;
pub use work_items::{
    CreateWorkItemRequest, DEFAULT_WORK_ITEMS_LIMIT, MAX_WORK_ITEMS_LIMIT, UpdateWorkItemRequest,
    WorkItemListResponse, WorkItemResponse, WorkItemStatusDto, WorkPriorityDto, WorkSourceKindDto,
};

pub use live_output::{ProcessStreamDto, RUN_OUTPUT_EVENT, TaskOutputResponse};
pub use oauth::OAuthAuthorizationResponse;
pub use repo_url::{MAX_REPO_URL_BYTES, validate_base_commit_sha, validate_repo_url};
pub use repositories::{
    AvailableRepositoriesResponse, AvailableRepositoryResponse, BulkCreateOutcomeDto,
    BulkCreateRepositoriesRequest, BulkCreateRepositoriesResponse, BulkCreateRepositoryResult,
    CreateRepositoryRequest, ForgeAccountTypeDto, ForgeAuthorizationResponse,
    ForgeConnectionListResponse, ForgeConnectionResponse, MAX_FORGE_NAME_BYTES,
    MAX_RUN_ACCESS_USERS, RepositoryListResponse, RepositoryResponse, ResolvedRefResponse,
    RunAccessDto, RunLimitsPatchDto, UpdateRepositoryRequest, WorkflowPolicyDto,
};
pub(crate) use repositories::{forge_git_ref, validate_ceiling};
pub(crate) use requests::reject_nul;
pub use requests::{
    CreateRunApiRequest, DEFAULT_EVENTS_LIST_LIMIT, DEFAULT_RUNS_LIST_LIMIT,
    DecideApprovalApiRequest, MAX_EVENTS_LIST_LIMIT, MAX_FEEDBACK_BYTES, MAX_PROMPT_BYTES,
    MAX_RUNS_LIST_LIMIT, MAX_VERIFY_ARG_BYTES, MAX_VERIFY_ARGS, MAX_WORKFLOW_NAME_BYTES,
    MAX_WORKFLOW_YAML_BYTES, RunLimitsApiDto, ValidateWorkflowApiRequest, ValidationError,
};
pub use responses::{
    ApprovalBindingResponse, ApprovalResponse, ArtifactListResponse, ArtifactSummaryResponse,
    EffectiveCommandResponse, EventListResponse, EventResponse, HealthResponse, PlanResponse,
    RUN_STREAM_DONE, RUN_STREAM_EVENT, RunDetailResponse, RunLimitsResponse, RunListResponse,
    RunResponse, RunStatusResponse, RunStreamDoneResponse, SNAPSHOT_STREAM_EVENT, TaskResponse,
    ValidateWorkflowApiResponse,
};
pub use task_logs::{
    DEFAULT_TASK_LOG_LIMIT_BYTES, JsonPreviewResponse, MAX_API_JSON_PREVIEW_BYTES,
    MAX_TASK_LOG_LIMIT_BYTES, TaskAttemptResponse, TaskDiagnosticsResponse, TaskLogKind,
    TaskLogListResponse, TaskLogMetadataResponse, build_json_preview, build_task_diagnostics,
    build_task_diagnostics_with_attempts, build_task_log_metadata, json_compact_byte_len,
};
pub use workflows::{
    ConvertWorkflowApiRequest, ConvertWorkflowApiResponse, CreateWorkflowApiRequest,
    CreateWorkflowRevisionApiRequest, DEFAULT_WORKFLOWS_LIST_LIMIT, MAX_WORKFLOWS_LIST_LIMIT,
    NodePositionDto, SnapshotRunResponse, UpdateWorkflowMetadataApiRequest, ViewportDto,
    WorkflowDetailResponse, WorkflowDraftProblem, WorkflowLayoutDto, WorkflowListResponse,
    WorkflowPageResponse, WorkflowResponse, WorkflowRevisionListResponse, WorkflowRevisionResponse,
    WorkflowRevisionSummaryResponse, WorkflowSnapshotResponse,
};
